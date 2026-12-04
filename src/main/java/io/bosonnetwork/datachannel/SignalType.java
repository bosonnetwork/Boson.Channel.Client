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

package io.bosonnetwork.datachannel;

/**
 * Wire message type for {@link SignalMessage}.
 */
public enum SignalType {
	/** Initial channel offer carrying ICE credentials, certificate fingerprint, and initial candidates. */
	OFFER(1),
	/** Answer to an offer carrying ICE credentials, certificate fingerprint, and initial candidates. */
	ANSWER(2),
	/** Trickle or cumulative candidate update (and/or end-of-candidates flag). */
	CANDIDATES(3),
	/** Explicit session rejection or teardown notice over signaling. */
	CLOSE(4);

	private final int wireCode;

	SignalType(int wireCode) {
		this.wireCode = wireCode;
	}

	/**
	 * Returns the integer wire code used in CBOR signaling messages.
	 *
	 * @return the wire code
	 */
	public int wireCode() {
		return wireCode;
	}

	/**
	 * Decodes a CBOR wire code to a {@link SignalType}.
	 *
	 * @param code integer wire code
	 * @return matching {@link SignalType}
	 * @throws IllegalArgumentException if unknown
	 */
	public static SignalType fromWireCode(int code) {
		return switch (code) {
			case 1 -> OFFER;
			case 2 -> ANSWER;
			case 3 -> CANDIDATES;
			case 4 -> CLOSE;
			default -> throw new IllegalArgumentException("Unknown SignalType wire code: " + code);
		};
	}
}
