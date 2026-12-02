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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import io.vertx.core.Vertx;
import io.vertx.core.http.HttpServer;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import io.bosonnetwork.ice.TransportType;

class TurnCredentialFetcherTest {
	private Vertx vertx;
	private HttpServer server;

	@BeforeEach
	void setUp() {
		vertx = Vertx.vertx();
	}

	@AfterEach
	void tearDown() throws Exception {
		if (server != null) {
			server.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
		}
		vertx.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
	}

	@Test
	void fetchesFreshCredentialsPerCallAndParsesUris() throws Exception {
		AtomicInteger calls = new AtomicInteger();
		AtomicReference<String> lastAuth = new AtomicReference<>();

		server = vertx.createHttpServer().requestHandler(req -> {
			if (!"/turn/v1/credentials".equals(req.path())) {
				req.response().setStatusCode(404).end();
				return;
			}
			int n = calls.incrementAndGet();
			lastAuth.set(req.getHeader("Authorization"));
			JsonObject body = new JsonObject()
					.put("username", "170000000" + n + ":peer")
					.put("password", "secret-" + n)
					.put("ttl", 43200)
					.put("uris", new JsonArray()
							.add("stun:turn.example.com:3478")
							.add("turn:turn.example.com:3478?transport=udp")
							.add("turn:[2001:db8::1]:3479?transport=tcp")
							.add("turns:turn.example.com:5349?transport=tcp"));
			req.response()
					.putHeader("Content-Type", "application/json")
					.end(body.encode());
		}).listen(0, "127.0.0.1").toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);

		String url = "http://127.0.0.1:" + server.actualPort() + "/turn";
		AtomicInteger tokenCounter = new AtomicInteger();
		try (TurnCredentialFetcher fetcher = TurnCredentialFetcher.builder(
				vertx, url, () -> CompletableFuture.completedFuture("tok-" + tokenCounter.incrementAndGet()))
				.build()) {

			List<IceServer> first = fetcher.getIceServers().get(5, TimeUnit.SECONDS);
			assertEquals("Bearer tok-1", lastAuth.get());
			assertEquals(3, first.size());

			assertFalse(first.get(0).isTurn());
			assertEquals("turn.example.com", first.get(0).getHost());
			assertEquals(3478, first.get(0).getPort());
			assertEquals(TransportType.UDP, first.get(0).getTransport());

			assertTrue(first.get(1).isTurn());
			assertEquals(TransportType.UDP, first.get(1).getTransport());
			assertEquals("1700000001:peer", first.get(1).getUsername());
			assertEquals("secret-1", first.get(1).getPassword());

			assertTrue(first.get(2).isTurn());
			assertEquals("2001:db8::1", first.get(2).getHost());
			assertEquals(3479, first.get(2).getPort());
			assertEquals(TransportType.TCP, first.get(2).getTransport());

			// Second call must hit the endpoint again with a fresh token (never cached).
			List<IceServer> second = fetcher.getIceServers().get(5, TimeUnit.SECONDS);
			assertEquals(2, calls.get());
			assertEquals("Bearer tok-2", lastAuth.get());
			assertEquals("secret-2", second.get(1).getPassword());
		}
	}

	@Test
	void mapsHttpErrorToTurnErrorAndRejectsWhenClosed() throws Exception {
		server = vertx.createHttpServer().requestHandler(req ->
				req.response().setStatusCode(401).end("unauthorized")
		).listen(0, "127.0.0.1").toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);

		String url = "http://127.0.0.1:" + server.actualPort();
		TurnCredentialFetcher fetcher = TurnCredentialFetcher.builder(
				vertx, url, () -> CompletableFuture.completedFuture("bad-token")).build();

		CompletionException ex = assertThrows(CompletionException.class,
				() -> fetcher.getIceServers().join());
		assertTrue(ex.getCause() instanceof ChannelException);
		assertEquals(ChannelException.ErrorCode.TURN_ERROR, ((ChannelException) ex.getCause()).getCode());

		fetcher.close();
		CompletionException closedEx = assertThrows(CompletionException.class,
				() -> fetcher.getIceServers().join());
		assertTrue(closedEx.getCause() instanceof ChannelException);
		assertEquals(ChannelException.ErrorCode.CLOSED, ((ChannelException) closedEx.getCause()).getCode());
	}
}
