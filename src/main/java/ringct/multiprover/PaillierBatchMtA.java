package ringct.multiprover;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import ringct.multiprover.network.NoOpProtocolNetwork;
import ringct.multiprover.network.ProtocolNetwork;
import ringct.multiprover.network.ProtocolWire;

/**
 * Paillier-based semi-honest BatchMtA.
 *
 * <p>The left participant encrypts each x coordinate. The right participant
 * homomorphically multiplies it by y and adds a statistically hiding mask. The
 * left participant decrypts the masked product; the right participant keeps
 * the negative mask. A Paillier key is generated once and reused per left
 * participant. This is a real privacy-preserving local implementation, but it
 * deliberately does not claim malicious security: production deployment must
 * add proofs of Paillier key/ciphertext validity and input bounds.
 */
public final class PaillierBatchMtA implements BatchMtA {
	private static final BigInteger ONE = BigInteger.ONE;
	private final int modulusBits;
	private final int statisticalSecurityBits;
	private final SecureRandom random;
	private final ThreadLocal<SecureRandom> workerRandom = ThreadLocal.withInitial(SecureRandom::new);
	private final Map<String, PaillierKeyPair> keys = new HashMap<>();
	private final Set<String> announcedKeys = new HashSet<>();
	private final ProtocolNetwork network;

	public PaillierBatchMtA() {
		this(2048, 128, NoOpProtocolNetwork.INSTANCE);
	}

	public PaillierBatchMtA(int modulusBits, int statisticalSecurityBits) {
		this(modulusBits, statisticalSecurityBits, NoOpProtocolNetwork.INSTANCE);
	}

	public PaillierBatchMtA(int modulusBits, int statisticalSecurityBits, ProtocolNetwork network) {
		if (modulusBits < 1024 || statisticalSecurityBits < 80) {
			throw new IllegalArgumentException("Paillier requires >=1024-bit modulus and >=80-bit mask");
		}
		this.modulusBits = modulusBits;
		this.statisticalSecurityBits = statisticalSecurityBits;
		this.random = new SecureRandom();
		if (network == null) throw new IllegalArgumentException("MtA network is required");
		this.network = network;
	}

	@Override
	public synchronized Shares multiply(String leftPartyId, String rightPartyId,
			List<BigInteger> x, List<BigInteger> y, BigInteger fieldModulus) {
		IdealBatchMtA.validate(x, y, fieldModulus);
		if (leftPartyId == null || rightPartyId == null || leftPartyId.equals(rightPartyId)) {
			throw new IllegalArgumentException("MtA requires two distinct participant identifiers");
		}
		int maskBits = 2 * fieldModulus.bitLength() + this.statisticalSecurityBits;
		if (maskBits + 2 >= this.modulusBits) {
			throw new IllegalArgumentException("Paillier modulus is too small for the field and mask");
		}
		PaillierKeyPair key = this.keys.computeIfAbsent(leftPartyId,
				ignored -> PaillierKeyPair.generate(this.modulusBits, this.random));
		String announcement = leftPartyId + "\u0000" + rightPartyId;
		if (this.announcedKeys.add(announcement)) {
			this.network.send(leftPartyId, rightPartyId,
					ProtocolWire.bigIntegers(java.util.Collections.singletonList(key.modulus),
							(this.modulusBits + 7) / 8));
		}
		List<BigInteger> encryptedInputs = coordinateStream(x.size())
				.mapToObj(i -> key.encrypt(x.get(i).mod(fieldModulus), this.workerRandom.get()))
				.collect(Collectors.toList());
		int ciphertextBytes = (2 * this.modulusBits + 7) / 8;
		this.network.send(leftPartyId, rightPartyId,
				ProtocolWire.bigIntegers(encryptedInputs, ciphertextBytes));

		List<MaskedCoordinate> maskedCoordinates = coordinateStream(x.size()).mapToObj(i -> {
			BigInteger xi = x.get(i).mod(fieldModulus);
			BigInteger yi = y.get(i).mod(fieldModulus);
			BigInteger mask;
			do {
				mask = new BigInteger(maskBits, this.workerRandom.get());
			} while (xi.multiply(yi).add(mask).compareTo(key.modulus) >= 0);

			BigInteger encryptedMask = key.encrypt(mask, this.workerRandom.get());
			BigInteger maskedProduct = encryptedInputs.get(i).modPow(yi, key.modulusSquared)
					.multiply(encryptedMask).mod(key.modulusSquared);
			return new MaskedCoordinate(maskedProduct, mask.negate().mod(fieldModulus));
		}).collect(Collectors.toList());
		List<BigInteger> encryptedOutputs = maskedCoordinates.stream()
				.map(coordinate -> coordinate.ciphertext).collect(Collectors.toList());
		List<BigInteger> right = maskedCoordinates.stream()
				.map(coordinate -> coordinate.rightShare).collect(Collectors.toList());
		this.network.send(rightPartyId, leftPartyId,
				ProtocolWire.bigIntegers(encryptedOutputs, ciphertextBytes));
		List<BigInteger> left = coordinateStream(encryptedOutputs.size())
				.mapToObj(i -> key.decrypt(encryptedOutputs.get(i)).mod(fieldModulus))
				.collect(Collectors.toList());
		return new Shares(left, right);
	}

	private static IntStream coordinateStream(int size) {
		IntStream stream = IntStream.range(0, size);
		return size >= 32 ? stream.parallel() : stream;
	}

	/** Generates and exchanges reusable Paillier public keys outside timed proving. */
	public synchronized void prepareParticipants(List<String> participantIds) {
		if (participantIds == null || participantIds.size() < 2) {
			throw new IllegalArgumentException("at least two Paillier participants are required");
		}
		for (String party : participantIds) {
			this.keys.computeIfAbsent(party,
					ignored -> PaillierKeyPair.generate(this.modulusBits, this.random));
		}
		for (String sender : participantIds) {
			PaillierKeyPair key = this.keys.get(sender);
			for (String receiver : participantIds) {
				if (sender.equals(receiver)) continue;
				this.network.send(sender, receiver,
						ProtocolWire.bigIntegers(java.util.Collections.singletonList(key.modulus),
								(this.modulusBits + 7) / 8));
				this.announcedKeys.add(sender + "\u0000" + receiver);
			}
		}
	}

	@Override
	public String securityModel() {
		return "PAILLIER_SEMI_HONEST_STATISTICALLY_MASKED";
	}

	int cachedKeyCount() {
		return this.keys.size();
	}

	private static final class PaillierKeyPair {
		private final BigInteger modulus;
		private final BigInteger modulusSquared;
		private final BigInteger generator;
		private final BigInteger lambda;
		private final BigInteger mu;

		private PaillierKeyPair(BigInteger modulus, BigInteger lambda) {
			this.modulus = modulus;
			this.modulusSquared = modulus.multiply(modulus);
			this.generator = modulus.add(ONE);
			this.lambda = lambda;
			BigInteger lValue = l(this.generator.modPow(lambda, this.modulusSquared), modulus);
			this.mu = lValue.modInverse(modulus);
		}

		private static PaillierKeyPair generate(int bits, SecureRandom random) {
			while (true) {
				BigInteger p = BigInteger.probablePrime(bits / 2, random);
				BigInteger q = BigInteger.probablePrime(bits - bits / 2, random);
				if (p.equals(q)) {
					continue;
				}
				BigInteger modulus = p.multiply(q);
				BigInteger lambda = lcm(p.subtract(ONE), q.subtract(ONE));
				if (lambda.gcd(modulus).equals(ONE)) {
					return new PaillierKeyPair(modulus, lambda);
				}
			}
		}

		private BigInteger encrypt(BigInteger message, SecureRandom random) {
			if (message.signum() < 0 || message.compareTo(this.modulus) >= 0) {
				throw new IllegalArgumentException("Paillier plaintext outside Z_N");
			}
			BigInteger nonce;
			do {
				nonce = new BigInteger(this.modulus.bitLength(), random);
			} while (nonce.signum() == 0 || nonce.compareTo(this.modulus) >= 0
					|| !nonce.gcd(this.modulus).equals(ONE));
			return this.generator.modPow(message, this.modulusSquared)
					.multiply(nonce.modPow(this.modulus, this.modulusSquared))
					.mod(this.modulusSquared);
		}

		private BigInteger decrypt(BigInteger ciphertext) {
			return l(ciphertext.modPow(this.lambda, this.modulusSquared), this.modulus)
					.multiply(this.mu).mod(this.modulus);
		}

		private static BigInteger l(BigInteger value, BigInteger modulus) {
			return value.subtract(ONE).divide(modulus);
		}

		private static BigInteger lcm(BigInteger a, BigInteger b) {
			return a.divide(a.gcd(b)).multiply(b);
		}
	}

	private static final class MaskedCoordinate {
		private final BigInteger ciphertext;
		private final BigInteger rightShare;
		private MaskedCoordinate(BigInteger ciphertext, BigInteger rightShare) {
			this.ciphertext = ciphertext;
			this.rightShare = rightShare;
		}
	}
}
