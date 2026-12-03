/*
 * Copyright (c) 2026 bosonnetwork.io
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

package io.bosonnetwork.channel;

import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiFunction;

import io.vertx.core.Vertx;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.Signature;

/**
 * Coordinates outbound and inbound {@link PeerChannel} sessions over a {@link SignalingChannel},
 * including deterministic simultaneous-open glare resolution.
 */
public final class PeerChannelManager implements AutoCloseable {
	private static final Logger log = LoggerFactory.getLogger(PeerChannelManager.class);
	private static final SecureRandom RANDOM = new SecureRandom();

	private final Vertx vertx;
	private final Id localPeerId;
	private final Signature.@Nullable PrivateKey identityPrivateKey;
	private final SignalingChannel signaling;
	private final IceServerProvider iceServerProvider;
	private final PeerChannelConfig config;
	private final @Nullable BiFunction<Id, SignalMessage, @Nullable PeerChannelListener> incomingHandler;

	private final Map<SessionKey, PeerChannel> channelsBySession = new ConcurrentHashMap<>();
	private final Map<SessionKey, AdmittingOffer> admittingOffers = new ConcurrentHashMap<>();
	private final Map<Id, PeerNegotiationState> negotiationsByPeer = new ConcurrentHashMap<>();
	private final Object negotiationLock = new Object();
	private final AutoCloseable signalingSubscription;
	private volatile boolean closed;

	private PeerChannelManager(Builder builder) {
		this.vertx = builder.vertx;
		this.localPeerId = builder.localPeerId;
		this.identityPrivateKey = builder.identityPrivateKey;
		this.signaling = builder.signaling;
		this.iceServerProvider = builder.iceServerProvider;
		this.config = builder.config;
		this.incomingHandler = builder.incomingHandler;

		if (this.config.isRequireIdentityBinding() && this.identityPrivateKey == null) {
			log.warn("PeerChannelConfig.requireIdentityBinding is enabled, but no identityPrivateKey was "
					+ "configured; remote peers requiring identity binding will reject our TLS certificate");
		}

		this.signalingSubscription = this.signaling.onMessage(this::onSignalReceived);
	}

	/**
	 * Starts building a {@link PeerChannelManager}.
	 *
	 * @param vertx       Vert.x instance
	 * @param localPeerId local Boson peer ID
	 * @param signaling   signaling transport for exchanging offers, answers, and candidates
	 * @return a new builder
	 */
	public static Builder builder(Vertx vertx, Id localPeerId, SignalingChannel signaling) {
		return new Builder(vertx, localPeerId, signaling);
	}

	/** @return local Boson peer ID */
	public Id getLocalPeerId() {
		return localPeerId;
	}

	/** @return default channel configuration */
	public PeerChannelConfig getConfig() {
		return config;
	}

	/**
	 * Opens a new {@link PeerChannel} to {@code remotePeerId} and returns a future that completes
	 * once the channel reaches {@link ChannelState#CONNECTED}.
	 *
	 * <p>If both peers initiate an offer simultaneously (glare), deterministic comparison of
	 * {@code (tieBreaker, peerId)} keeps one peer as offerer and transparently transitions the
	 * other to answerer using the same {@code listener}, so both callers' futures complete with a
	 * connected channel.
	 *
	 * @param remotePeerId target Boson peer ID
	 * @param listener     lifecycle, stream, and datagram listener for the channel
	 * @return a future completing with the connected {@link PeerChannel}
	 */
	public CompletableFuture<PeerChannel> openChannel(Id remotePeerId, PeerChannelListener listener) {
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		Objects.requireNonNull(listener, "listener");
		if (closed) {
			return CompletableFuture.failedFuture(
					new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
		}

		CompletableFuture<PeerChannel> result = new CompletableFuture<>();
		PendingOutbound pending = new PendingOutbound(remotePeerId, listener, result);

		boolean startNow;
		synchronized (negotiationLock) {
			if (closed) {
				result.completeExceptionally(
						new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
				return result;
			}
			PeerNegotiationState state = negotiationsByPeer.computeIfAbsent(
					remotePeerId, k -> new PeerNegotiationState());
			state.outboundQueue.addLast(pending);
			startNow = !state.outboundActive && state.activeInboundCount == 0;
			if (startNow) {
				state.outboundActive = true;
			}
		}

		if (startNow) {
			driveOutboundQueue(remotePeerId, pending);
		}
		return result;
	}

	private void driveOutboundQueue(Id remotePeerId, PendingOutbound first) {
		PendingOutbound current = first;
		while (current != null) {
			if (startSingleOutbound(current)) {
				return;
			}
			synchronized (negotiationLock) {
				current = finishOutboundAndNextLocked(remotePeerId, current);
			}
		}
	}

	private boolean startSingleOutbound(PendingOutbound pending) {
		if (closed) {
			if (pending.claimed.compareAndSet(false, true)) {
				pending.result.completeExceptionally(
						new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
			}
			return false;
		}

		SessionKey key = null;
		PeerChannel channel = null;
		try {
			byte[] sessionId = new byte[SignalMessage.SESSION_ID_BYTES];
			RANDOM.nextBytes(sessionId);
			// Use a non-zero 63-bit unsigned value so CBOR always encodes Major Type 0 (u64-compatible).
			long tieBreaker = RANDOM.nextLong() & Long.MAX_VALUE;
			if (tieBreaker == 0L) {
				tieBreaker = 1L;
			}

			SessionKey sessionKey = new SessionKey(sessionId);
			key = sessionKey;
			PeerChannel created = new PeerChannel(
					vertx, localPeerId, pending.remotePeerId, sessionId,
					true, tieBreaker, identityPrivateKey, config,
					signaling, iceServerProvider, pending.listener,
					ch -> channelsBySession.remove(sessionKey, ch));
			channel = created;

			synchronized (negotiationLock) {
				if (closed) {
					created.close(0L, "manager closed");
					if (pending.claimed.compareAndSet(false, true)) {
						pending.result.completeExceptionally(
								new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
					}
					return false;
				}
				PeerNegotiationState state = negotiationsByPeer.get(pending.remotePeerId);
				if (state != null && state.activeInboundCount > 0) {
					// An inbound offer reserved the peer while we were generating the cert;
					// defer this outbound until finishInboundNegotiation() drains the queue.
					created.close(0L, "deferred behind inbound negotiation");
					state.outboundActive = false;
					return true;
				}
				pending.channel = created;
			}

			channelsBySession.put(sessionKey, created);
			if (closed) {
				channelsBySession.remove(sessionKey, created);
				created.close(0L, "manager closed");
				if (pending.claimed.compareAndSet(false, true)) {
					pending.result.completeExceptionally(
							new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
				}
				return false;
			}

			created.ready().whenComplete((ch, err) -> {
				if (!pending.claimed.compareAndSet(false, true)) {
					// Glare handler has already claimed result and chained the replacement answerer channel.
					return;
				}
				try {
					if (err != null) {
						pending.result.completeExceptionally(err);
					} else {
						pending.result.complete(ch);
					}
				} finally {
					finishPendingOutbound(pending);
				}
			});

			created.startOfferer();
			return true;
		} catch (RuntimeException | Error t) {
			if (key != null && channel != null) {
				channelsBySession.remove(key, channel);
				try {
					channel.close(0L, "open failed");
				} catch (RuntimeException ignored) {
				}
			}
			if (pending.claimed.compareAndSet(false, true)) {
				pending.result.completeExceptionally(t);
			}
			if (t instanceof Error) {
				synchronized (negotiationLock) {
					finishOutboundAndNextLocked(pending.remotePeerId, pending);
				}
				throw t;
			}
			return false;
		}
	}

	/**
	 * Returns a snapshot of currently tracked active or negotiating channels.
	 *
	 * @return list of active channels
	 */
	public List<PeerChannel> getActiveChannels() {
		return new ArrayList<>(channelsBySession.values());
	}

	private void onSignalReceived(Id fromPeerId, SignalMessage msg) {
		if (closed) {
			return;
		}
		SessionKey key = new SessionKey(msg.getSessionId());
		if (msg.getType() == SignalType.OFFER) {
			handleIncomingOffer(fromPeerId, key, msg);
			return;
		}

		PeerChannel existing = channelsBySession.get(key);
		if (existing == null) {
			log.debug("Dropping {} from {} for unknown session", msg.getType(), fromPeerId);
			return;
		}
		if (!existing.getRemotePeerId().equals(fromPeerId)) {
			log.warn("Ignoring {} from unexpected peer {} (expected {})",
					msg.getType(), fromPeerId, existing.getRemotePeerId());
			return;
		}
		existing.handleSignal(msg);
	}

	private void handleIncomingOffer(Id fromPeerId, SessionKey key, SignalMessage offer) {
		PeerChannel existingSameSession = channelsBySession.get(key);
		if (existingSameSession != null) {
			// Retransmitted or snapshot-updated OFFER for an already accepted session: forward candidates.
			if (existingSameSession.getRemotePeerId().equals(fromPeerId)) {
				forwardOfferCandidates(existingSameSession, offer);
			}
			return;
		}

		if (isStaleOffer(offer)) {
			log.debug("Ignoring stale incoming OFFER from {} (createdAt={})", fromPeerId, offer.getCreatedAt());
			return;
		}

		AdmittingOffer mine = new AdmittingOffer(fromPeerId);
		AdmittingOffer existingAdmitting = admittingOffers.putIfAbsent(key, mine);
		if (existingAdmitting != null) {
			synchronized (existingAdmitting) {
				if (existingAdmitting.peerId.equals(fromPeerId)) {
					PeerChannel concurrent = channelsBySession.get(key);
					if (concurrent != null && concurrent.getRemotePeerId().equals(fromPeerId)) {
						forwardOfferCandidates(concurrent, offer);
					} else {
						existingAdmitting.deferred.add(offer);
					}
				}
			}
			return;
		}

		try {
			PeerChannel existingAfterClaim = channelsBySession.get(key);
			if (existingAfterClaim != null) {
				if (existingAfterClaim.getRemotePeerId().equals(fromPeerId)) {
					forwardOfferCandidates(existingAfterClaim, offer);
				}
				return;
			}

			// Simultaneous-open glare detection; if no active outbound offer exists, reserve an inbound
			// negotiation slot atomically so concurrent openChannel(fromPeerId) calls wait behind our ANSWER.
			GlareResolution glare = resolveGlareOrReserveInbound(fromPeerId, offer.getTieBreaker());
			if (glare.localWon) {
				log.debug("Glare with {}: local offer wins; ignoring remote offer", fromPeerId);
				return;
			}
			if (glare.yieldedOutbound != null) {
				PendingOutbound outbound = glare.yieldedOutbound;
				PeerChannel localOfferChannel = outbound.channel;
				log.debug("Glare with {}: remote offer wins; switching to answerer", fromPeerId);
				if (localOfferChannel != null) {
					localOfferChannel.yieldSilentlyForGlare();
				}
				PeerChannel answerer;
				try {
					answerer = acceptOfferWithListener(fromPeerId, key, offer, outbound.listener);
				} catch (RuntimeException e) {
					try {
						outbound.result.completeExceptionally(e);
					} finally {
						finishPendingOutbound(outbound);
					}
					return;
				}
				if (answerer == null) {
					try {
						outbound.result.completeExceptionally(
								new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
					} finally {
						finishPendingOutbound(outbound);
					}
					return;
				}
				answerer.ready().whenComplete((ch, err) -> {
					try {
						if (err != null) {
							outbound.result.completeExceptionally(err);
						} else {
							outbound.result.complete(ch);
						}
					} finally {
						finishPendingOutbound(outbound);
					}
				});
				return;
			}

			boolean inboundHandedOff = false;
			try {
				if (incomingHandler == null) {
					log.debug("Rejecting incoming OFFER from {}: no incoming channel handler configured", fromPeerId);
					signaling.send(fromPeerId, SignalMessage.builder(SignalType.CLOSE, offer.getSessionId())
							.reasonCode(1)
							.build());
					return;
				}

				PeerChannelListener listener;
				try {
					listener = incomingHandler.apply(fromPeerId, offer);
				} catch (RuntimeException e) {
					log.warn("Incoming channel handler threw for peer {}", fromPeerId, e);
					listener = null;
				}
				if (listener == null) {
					signaling.send(fromPeerId, SignalMessage.builder(SignalType.CLOSE, offer.getSessionId())
							.reasonCode(1)
							.build());
					return;
				}

				PeerChannel answerer = acceptOfferWithListener(fromPeerId, key, offer, listener);
				if (answerer != null) {
					inboundHandedOff = true;
					answerer.ready().whenComplete((ch, err) -> finishInboundNegotiation(fromPeerId));
				}
			} finally {
				if (!inboundHandedOff) {
					finishInboundNegotiation(fromPeerId);
				}
			}
		} finally {
			List<SignalMessage> extra;
			synchronized (mine) {
				admittingOffers.remove(key, mine);
				extra = mine.deferred.isEmpty() ? List.of() : new ArrayList<>(mine.deferred);
			}
			if (!extra.isEmpty()) {
				PeerChannel admitted = channelsBySession.get(key);
				if (admitted != null && admitted.getRemotePeerId().equals(fromPeerId)) {
					for (SignalMessage dup : extra) {
						forwardOfferCandidates(admitted, dup);
					}
				}
			}
		}
	}

	private static void forwardOfferCandidates(PeerChannel channel, SignalMessage offer) {
		channel.handleSignal(SignalMessage.builder(SignalType.CANDIDATES, offer.getSessionId())
				.candidates(offer.getCandidates())
				.endOfCandidates(offer.isEndOfCandidates())
				.build());
	}

	private boolean isStaleOffer(SignalMessage offer) {
		long createdAt = offer.getCreatedAt();
		long maxAgeSeconds = config.getMaxOfferAge().toSeconds();
		if (createdAt <= 0L || maxAgeSeconds <= 0L) {
			return false;
		}
		long nowSeconds = System.currentTimeMillis() / 1000L;
		return (nowSeconds - createdAt) > maxAgeSeconds;
	}

	private @Nullable PeerChannel acceptOfferWithListener(Id fromPeerId, SessionKey key,
			SignalMessage offer, PeerChannelListener listener) {
		PeerChannel answerer = new PeerChannel(
				vertx, localPeerId, fromPeerId, offer.getSessionId(),
				false, 0L, identityPrivateKey, config,
				signaling, iceServerProvider, listener,
				ch -> channelsBySession.remove(key, ch));
		PeerChannel existing = channelsBySession.putIfAbsent(key, answerer);
		if (existing != null) {
			answerer.close(0L, "duplicate session");
			if (existing.getRemotePeerId().equals(fromPeerId)) {
				forwardOfferCandidates(existing, offer);
			}
			return null;
		}
		if (closed) {
			channelsBySession.remove(key, answerer);
			answerer.close(0L, "manager closed");
			return null;
		}
		answerer.startAnswerer(offer);
		return answerer;
	}

	private void finishPendingOutbound(PendingOutbound pending) {
		PendingOutbound next;
		synchronized (negotiationLock) {
			next = finishOutboundAndNextLocked(pending.remotePeerId, pending);
		}
		if (next != null) {
			driveOutboundQueue(pending.remotePeerId, next);
		}
	}

	private @Nullable PendingOutbound finishOutboundAndNextLocked(Id remotePeerId, PendingOutbound pending) {
		PeerNegotiationState state = negotiationsByPeer.get(remotePeerId);
		if (state == null) {
			return null;
		}
		boolean wasHead = state.outboundQueue.peekFirst() == pending;
		state.outboundQueue.remove(pending);
		if (wasHead) {
			state.outboundActive = false;
		}
		if (state.outboundQueue.isEmpty()) {
			if (state.activeInboundCount == 0 && !state.outboundActive) {
				negotiationsByPeer.remove(remotePeerId);
			}
			return null;
		}
		if (!closed && !state.outboundActive && state.activeInboundCount == 0) {
			state.outboundActive = true;
			return state.outboundQueue.peekFirst();
		}
		return null;
	}

	private void finishInboundNegotiation(Id remotePeerId) {
		PendingOutbound next = null;
		synchronized (negotiationLock) {
			PeerNegotiationState state = negotiationsByPeer.get(remotePeerId);
			if (state == null) {
				return;
			}
			if (state.activeInboundCount > 0) {
				state.activeInboundCount--;
			}
			if (state.activeInboundCount == 0 && !state.outboundActive) {
				if (state.outboundQueue.isEmpty()) {
					negotiationsByPeer.remove(remotePeerId);
				} else if (!closed) {
					state.outboundActive = true;
					next = state.outboundQueue.peekFirst();
				}
			}
		}
		if (next != null) {
			driveOutboundQueue(remotePeerId, next);
		}
	}

	private GlareResolution resolveGlareOrReserveInbound(Id remotePeerId, long remoteTieBreaker) {
		synchronized (negotiationLock) {
			PeerNegotiationState state = negotiationsByPeer.computeIfAbsent(
					remotePeerId, k -> new PeerNegotiationState());
			if (state.outboundActive) {
				PendingOutbound head = state.outboundQueue.peekFirst();
				if (head != null && head.channel != null && !head.claimed.get()) {
					PeerChannel localOfferChannel = head.channel;
					if (localWinsGlare(localOfferChannel.getTieBreaker(), localPeerId, remoteTieBreaker, remotePeerId)) {
						return GlareResolution.LOCAL_WINS;
					}
					if (head.claimed.compareAndSet(false, true)) {
						// Keep head active until replacement answerer finishes negotiating so
						// queued opens for the same peer remain serialized behind this negotiation.
						return new GlareResolution(false, head);
					}
				}
			}
			state.activeInboundCount++;
			return GlareResolution.NONE;
		}
	}

	/**
	 * Deterministic glare tie-breaker: higher unsigned 64-bit tieBreaker wins; exact ties break by
	 * unsigned lexicographical comparison of peer ID bytes.
	 */
	static boolean localWinsGlare(long localTieBreaker, Id localId, long remoteTieBreaker, Id remoteId) {
		int cmp = Long.compareUnsigned(localTieBreaker, remoteTieBreaker);
		if (cmp != 0) {
			return cmp > 0;
		}
		return Arrays.compareUnsigned(localId.bytesUnsafe(), remoteId.bytesUnsafe()) > 0;
	}

	/**
	 * Closes all active channels managed by this manager.
	 *
	 * @return a future completing once all active channels have closed
	 */
	public CompletableFuture<Void> closeAll() {
		closed = true;
		try {
			signalingSubscription.close();
		} catch (Exception e) {
			log.debug("Error closing signaling subscription: {}", e.getMessage());
		}
		List<PendingOutbound> queuedOutbounds = new ArrayList<>();
		synchronized (negotiationLock) {
			for (PeerNegotiationState state : negotiationsByPeer.values()) {
				for (PendingOutbound pending : state.outboundQueue) {
					if (pending.channel == null && pending.claimed.compareAndSet(false, true)) {
						queuedOutbounds.add(pending);
					}
				}
			}
			negotiationsByPeer.clear();
		}
		for (PendingOutbound pending : queuedOutbounds) {
			pending.result.completeExceptionally(
					new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
		}
		List<CompletableFuture<Void>> futures = new ArrayList<>();
		for (PeerChannel ch : new ArrayList<>(channelsBySession.values())) {
			futures.add(ch.close(0L, "manager closed"));
		}
		return CompletableFuture.allOf(futures.toArray(new CompletableFuture<?>[0]));
	}

	@Override
	public void close() {
		closeAll();
	}

	private static final class PeerNegotiationState {
		int activeInboundCount;
		boolean outboundActive;
		final Deque<PendingOutbound> outboundQueue = new ArrayDeque<>();
	}

	private static final class PendingOutbound {
		final Id remotePeerId;
		final PeerChannelListener listener;
		final CompletableFuture<PeerChannel> result;
		volatile @Nullable PeerChannel channel;
		final AtomicBoolean claimed = new AtomicBoolean();

		PendingOutbound(Id remotePeerId, PeerChannelListener listener, CompletableFuture<PeerChannel> result) {
			this.remotePeerId = remotePeerId;
			this.listener = listener;
			this.result = result;
		}
	}

	private static final class AdmittingOffer {
		final Id peerId;
		final List<SignalMessage> deferred = new ArrayList<>();

		AdmittingOffer(Id peerId) {
			this.peerId = peerId;
		}
	}

	private static final class GlareResolution {
		static final GlareResolution NONE = new GlareResolution(false, null);
		static final GlareResolution LOCAL_WINS = new GlareResolution(true, null);

		final boolean localWon;
		final @Nullable PendingOutbound yieldedOutbound;

		GlareResolution(boolean localWon, @Nullable PendingOutbound yieldedOutbound) {
			this.localWon = localWon;
			this.yieldedOutbound = yieldedOutbound;
		}
	}

	private static final class SessionKey {
		private final byte[] bytes;
		private final int hash;

		SessionKey(byte[] bytes) {
			this.bytes = bytes.clone();
			this.hash = Arrays.hashCode(this.bytes);
		}

		@Override
		public boolean equals(Object other) {
			if (this == other) {
				return true;
			}
			if (!(other instanceof SessionKey)) {
				return false;
			}
			return Arrays.equals(bytes, ((SessionKey) other).bytes);
		}

		@Override
		public int hashCode() {
			return hash;
		}
	}

	/** Builder for {@link PeerChannelManager}. */
	public static final class Builder {
		private final Vertx vertx;
		private final Id localPeerId;
		private final SignalingChannel signaling;
		private Signature.@Nullable PrivateKey identityPrivateKey;
		private IceServerProvider iceServerProvider = IceServerProvider.none();
		private PeerChannelConfig config = PeerChannelConfig.defaults();
		private @Nullable BiFunction<Id, SignalMessage, @Nullable PeerChannelListener> incomingHandler;

		private Builder(Vertx vertx, Id localPeerId, SignalingChannel signaling) {
			this.vertx = Objects.requireNonNull(vertx, "vertx");
			this.localPeerId = Objects.requireNonNull(localPeerId, "localPeerId");
			this.signaling = Objects.requireNonNull(signaling, "signaling");
		}

		/**
		 * Supplies the local Ed25519 identity private key used to embed a Boson identity binding
		 * inside each channel's ephemeral self-signed ECDSA P-256 TLS certificate.
		 *
		 * @param identityPrivateKey optional Ed25519 private key
		 * @return this builder
		 */
		public Builder identityPrivateKey(Signature.@Nullable PrivateKey identityPrivateKey) {
			this.identityPrivateKey = identityPrivateKey;
			return this;
		}

		/**
		 * Sets the STUN/TURN server provider (defaults to {@link IceServerProvider#none()}).
		 *
		 * @param provider ICE server provider
		 * @return this builder
		 */
		public Builder iceServerProvider(IceServerProvider provider) {
			this.iceServerProvider = Objects.requireNonNull(provider, "provider");
			return this;
		}

		/**
		 * Sets channel configuration (defaults to {@link PeerChannelConfig#defaults()}).
		 *
		 * @param config channel configuration
		 * @return this builder
		 */
		public Builder config(PeerChannelConfig config) {
			this.config = Objects.requireNonNull(config, "config");
			return this;
		}

		/**
		 * Registers the handler invoked for incoming channel offers. Returning a non-null
		 * {@link PeerChannelListener} accepts the channel; returning {@code null} rejects it.
		 *
		 * @param handler incoming offer handler
		 * @return this builder
		 */
		public Builder incomingHandler(
				@Nullable BiFunction<Id, SignalMessage, @Nullable PeerChannelListener> handler) {
			this.incomingHandler = handler;
			return this;
		}

		/**
		 * Builds the {@link PeerChannelManager} and registers its message listener on the
		 * {@link SignalingChannel}.
		 *
		 * @return a new manager instance
		 */
		public PeerChannelManager build() {
			return new PeerChannelManager(this);
		}
	}
}
