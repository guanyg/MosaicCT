package ringct.multiprover.distributed;

import java.io.IOException;
import java.io.Serializable;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;

/** Online two-process Paillier MtA; the left key is reusable across calls. */
final class TwoPartyPaillierMtA {
	private static final BigInteger ONE = BigInteger.ONE;
	private static final ThreadLocal<SecureRandom> RANDOM =
			ThreadLocal.withInitial(SecureRandom::new);
	private final int modulusBits;
	private final int statisticalBits;
	private final KeyPair key;
	private final ExecutorService cryptoExecutor;

	TwoPartyPaillierMtA(int modulusBits, int statisticalBits,
			ExecutorService cryptoExecutor) {
		if (modulusBits < 1024 || statisticalBits < 80) throw new IllegalArgumentException("invalid Paillier security parameters");
		if (cryptoExecutor == null) throw new IllegalArgumentException("crypto executor is required");
		this.modulusBits = modulusBits;
		this.statisticalBits = statisticalBits;
		this.cryptoExecutor = cryptoExecutor;
		this.key = KeyPair.generate(modulusBits);
	}

	void announce(MosaicWireChannel channel) throws IOException {
		Map<String, Serializable> values = new HashMap<>();
		values.put("modulus", this.key.modulus);
		values.put("modulusBits", this.modulusBits);
		values.put("statisticalBits", this.statisticalBits);
		channel.send(new MosaicWireMessage("MTA_SETUP", values));
		MosaicWireMessage acknowledgement = channel.receive();
		if (!"MTA_SETUP_OK".equals(acknowledgement.type)) throw new IOException("MtA setup was not acknowledged");
	}

	List<BigInteger> multiply(MosaicWireChannel channel, String label,
			List<BigInteger> leftInput, BigInteger fieldModulus) throws IOException {
		ArrayList<BigInteger> encrypted = parallelMap(leftInput.size(), index ->
				this.key.encrypt(leftInput.get(index).mod(fieldModulus)), this.cryptoExecutor);
		Map<String, Serializable> values = new HashMap<>();
		values.put("label", label);
		values.put("encrypted", encrypted);
		values.put("fieldModulus", fieldModulus);
		channel.send(new MosaicWireMessage("MTA_REQUEST", values));
		MosaicWireMessage response = channel.receive();
		if (!"MTA_RESPONSE".equals(response.type)
				|| !label.equals(response.get("label", String.class))) {
			throw new IOException("unexpected MtA response");
		}
		List<BigInteger> ciphertexts = bigIntegers(response, "ciphertexts");
		return parallelMap(ciphertexts.size(), index ->
				this.key.decrypt(ciphertexts.get(index)).mod(fieldModulus), this.cryptoExecutor);
	}

	static RemoteSetup acceptSetup(MosaicWireChannel channel, MosaicWireMessage setup) throws IOException {
		RemoteSetup result = new RemoteSetup(setup.get("modulus", BigInteger.class),
				setup.get("modulusBits", Integer.class), setup.get("statisticalBits", Integer.class));
		channel.send(new MosaicWireMessage("MTA_SETUP_OK"));
		return result;
	}

	static List<BigInteger> respond(MosaicWireChannel channel, MosaicWireMessage request,
			RemoteSetup setup, List<BigInteger> rightInput,
			ExecutorService cryptoExecutor) throws IOException {
		String label = request.get("label", String.class);
		BigInteger fieldModulus = request.get("fieldModulus", BigInteger.class);
		List<BigInteger> encrypted = bigIntegers(request, "encrypted");
		if (encrypted.size() != rightInput.size()) throw new IllegalArgumentException("MtA dimensions differ");
		int maskBits = 2 * fieldModulus.bitLength() + setup.statisticalBits;
		if (maskBits + 2 >= setup.modulusBits) throw new IllegalArgumentException("Paillier modulus is too small");
		BigInteger modulusSquared = setup.modulus.multiply(setup.modulus);
		ArrayList<ResponseCoordinate> coordinates = parallelMap(encrypted.size(), index -> {
			BigInteger y = rightInput.get(index).mod(fieldModulus);
			BigInteger mask = randomMask(maskBits, fieldModulus, setup.modulus);
			BigInteger encryptedMask = encrypt(mask, setup.modulus, modulusSquared);
			BigInteger ciphertext = encrypted.get(index).modPow(y, modulusSquared)
					.multiply(encryptedMask).mod(modulusSquared);
			return new ResponseCoordinate(ciphertext, mask.negate().mod(fieldModulus));
		}, cryptoExecutor);
		ArrayList<BigInteger> ciphertexts = new ArrayList<>(coordinates.size());
		List<BigInteger> rightShares = new ArrayList<>(coordinates.size());
		for (ResponseCoordinate coordinate : coordinates) {
			ciphertexts.add(coordinate.ciphertext);
			rightShares.add(coordinate.share);
		}
		Map<String, Serializable> values = new HashMap<>();
		values.put("label", label);
		values.put("ciphertexts", ciphertexts);
		channel.send(new MosaicWireMessage("MTA_RESPONSE", values));
		return rightShares;
	}

	@SuppressWarnings("unchecked")
	private static ArrayList<BigInteger> bigIntegers(MosaicWireMessage message, String name) {
		Serializable value = message.values.get(name);
		if (!(value instanceof ArrayList<?>)) throw new IllegalArgumentException("invalid integer list " + name);
		return (ArrayList<BigInteger>) value;
	}

	static final class RemoteSetup {
		final BigInteger modulus;
		final int modulusBits;
		final int statisticalBits;
		RemoteSetup(BigInteger modulus, int modulusBits, int statisticalBits) {
			this.modulus = modulus;
			this.modulusBits = modulusBits;
			this.statisticalBits = statisticalBits;
		}
	}

	private static BigInteger randomMask(int maskBits, BigInteger fieldModulus,
			BigInteger modulus) {
		BigInteger limit = fieldModulus.subtract(ONE).pow(2);
		BigInteger mask;
		do { mask = new BigInteger(maskBits, RANDOM.get()); }
		while (limit.add(mask).compareTo(modulus) >= 0);
		return mask;
	}

	private static BigInteger encrypt(BigInteger message, BigInteger modulus,
			BigInteger modulusSquared) {
		BigInteger nonce;
		do { nonce = new BigInteger(modulus.bitLength(), RANDOM.get()); }
		while (nonce.signum() == 0 || nonce.compareTo(modulus) >= 0 || !nonce.gcd(modulus).equals(ONE));
		// For Paillier's standard g=n+1, g^m mod n^2 = 1+m*n.
		return ONE.add(message.multiply(modulus)).mod(modulusSquared)
				.multiply(nonce.modPow(modulus, modulusSquared)).mod(modulusSquared);
	}

	private static final class KeyPair {
		final BigInteger modulus;
		final BigInteger modulusSquared;
		final BigInteger generator;
		final BigInteger lambda;
		final BigInteger mu;
		final BigInteger pSquared;
		final BigInteger qSquared;
		final BigInteger pSquaredInverseModQSquared;

		KeyPair(BigInteger p, BigInteger q, BigInteger lambda) {
			BigInteger modulus = p.multiply(q);
			this.modulus = modulus;
			this.modulusSquared = modulus.multiply(modulus);
			this.generator = modulus.add(ONE);
			this.lambda = lambda;
			this.mu = l(this.generator.modPow(lambda, this.modulusSquared), modulus).modInverse(modulus);
			this.pSquared = p.multiply(p);
			this.qSquared = q.multiply(q);
			this.pSquaredInverseModQSquared = this.pSquared.modInverse(this.qSquared);
		}

		static KeyPair generate(int bits) {
			while (true) {
				BigInteger p = BigInteger.probablePrime(bits / 2, RANDOM.get());
				BigInteger q = BigInteger.probablePrime(bits - bits / 2, RANDOM.get());
				if (p.equals(q)) continue;
				BigInteger modulus = p.multiply(q);
				BigInteger lambda = lcm(p.subtract(ONE), q.subtract(ONE));
				if (lambda.gcd(modulus).equals(ONE)) return new KeyPair(p, q, lambda);
			}
		}

		BigInteger encrypt(BigInteger message) {
			return TwoPartyPaillierMtA.encrypt(message, this.modulus, this.modulusSquared);
		}

		BigInteger decrypt(BigInteger ciphertext) {
			BigInteger moduloP = ciphertext.mod(this.pSquared).modPow(this.lambda, this.pSquared);
			BigInteger moduloQ = ciphertext.mod(this.qSquared).modPow(this.lambda, this.qSquared);
			BigInteger combined = moduloP.add(this.pSquared.multiply(moduloQ.subtract(moduloP)
					.multiply(this.pSquaredInverseModQSquared).mod(this.qSquared)));
			return l(combined.mod(this.modulusSquared), this.modulus)
					.multiply(this.mu).mod(this.modulus);
		}

		private static BigInteger l(BigInteger value, BigInteger modulus) {
			return value.subtract(ONE).divide(modulus);
		}

		private static BigInteger lcm(BigInteger left, BigInteger right) {
			return left.divide(left.gcd(right)).multiply(right);
		}
	}

	private interface IndexedOperation<T> { T apply(int index); }

	private static <T> ArrayList<T> parallelMap(int size, IndexedOperation<T> operation,
			ExecutorService executor) throws IOException {
		List<Future<T>> futures = new ArrayList<>(size);
		for (int i = 0; i < size; i++) {
			final int index = i;
			futures.add(executor.submit(() -> operation.apply(index)));
		}
		ArrayList<T> result = new ArrayList<>(size);
		try {
			for (Future<T> future : futures) result.add(future.get());
			return result;
		} catch (InterruptedException exception) {
			Thread.currentThread().interrupt();
			throw new IOException("MtA cryptographic work was interrupted", exception);
		} catch (ExecutionException exception) {
			throw new IOException("MtA cryptographic work failed", exception.getCause());
		}
	}

	private static final class ResponseCoordinate {
		final BigInteger ciphertext;
		final BigInteger share;
		ResponseCoordinate(BigInteger ciphertext, BigInteger share) {
			this.ciphertext = ciphertext;
			this.share = share;
		}
	}

	private static BigInteger l(BigInteger value, BigInteger modulus) {
		return value.subtract(ONE).divide(modulus);
	}
}
