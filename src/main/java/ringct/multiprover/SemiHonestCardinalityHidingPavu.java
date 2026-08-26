package ringct.multiprover;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import commitment.Commitment;
import commitment.Commiter;
import config.CommiterConfig;
import ringct.multiprover.network.NoOpProtocolNetwork;
import ringct.multiprover.network.ProtocolNetwork;
import ringct.multiprover.network.ProtocolWire;

/**
 * Semi-honest, cardinality-hiding PAVU specialized to MosaicCT_mp random record
 * identifiers.
 *
 * <p>Every party submits the same public capacity. Real and dummy identifiers
 * are ElGamal-encrypted under a joint key together with an encrypted validity
 * bit. All parties rerandomize and shuffle the fixed-size ciphertext list, then
 * apply their partial decryption. Only after the last shuffle are dummy records
 * filtered. At least one honest shuffle hides record origins under DDH; at
 * least two honest parties are necessary for their aggregate contribution to
 * admit more than one private allocation. No verifiable shuffle or decryption
 * proof is included, so this class intentionally targets honest-but-curious
 * participants only.
 */
public final class SemiHonestCardinalityHidingPavu implements PositionAwareVectorUnion {
	private static final String COMBINER = "COMBINER";
	private final Commiter commiter = CommiterConfig.getInstance().getCommiter();
	private final BigInteger fieldModulus = CommiterConfig.getInstance().getKey().getN();
	private final SecureRandom random = new SecureRandom();
	private final ProtocolNetwork network;

	public SemiHonestCardinalityHidingPavu() {
		this(NoOpProtocolNetwork.INSTANCE);
	}

	public SemiHonestCardinalityHidingPavu(ProtocolNetwork network) {
		if (network == null) throw new IllegalArgumentException("PAVU network is required");
		this.network = network;
	}

	@Override
	public <T> Layout<T> align(List<String> participantOrder, Map<String, List<T>> localRecords,
			int publicTotalRecords, int publicCapacityPerParticipant) {
		validate(participantOrder, localRecords, publicTotalRecords, publicCapacityPerParticipant);
		for (List<T> records : localRecords.values()) {
			for (T record : records) {
				if (!(record instanceof Commitment)) {
					throw new IllegalArgumentException("MosaicCT_mp PAVU merge expects group commitments");
				}
			}
		}

		Map<String, BigInteger> secretKeyShares = new HashMap<>();
		Commitment jointPublicKey = this.commiter.getIdentity();
		for (String party : participantOrder) {
			BigInteger secret = randomScalar();
			secretKeyShares.put(party, secret);
			Commitment publicShare = this.commiter.mulG(secret);
			jointPublicKey = jointPublicKey.add(publicShare);
			for (String recipient : participantOrder) {
				if (!party.equals(recipient)) this.network.send(party, recipient, ProtocolWire.points(publicShare));
			}
		}

		Map<String, List<Commitment>> localIdentifiers = new HashMap<>();
		Map<String, Ownership<T>> ownersByIdentifier = new HashMap<>();
		Set<String> usedIdentifierKeys = new HashSet<>();
		List<CipherPacket> packets = new ArrayList<>();
		String firstMixer = participantOrder.get(0);
		for (String party : participantOrder) {
			List<T> records = localRecords.get(party);
			List<Commitment> identifiers = new ArrayList<>();
			List<CipherPacket> localPackets = new ArrayList<>();
			for (int slot = 0; slot < publicCapacityPerParticipant; slot++) {
				Commitment identifier;
				String identifierKey;
				do {
					identifier = this.commiter.mulG(nonZeroRandomScalar());
					identifierKey = pointKey(identifier);
				} while (!usedIdentifierKeys.add(identifierKey));
				boolean real = slot < records.size();
				Commitment flag = real ? this.commiter.getG() : this.commiter.getIdentity();
				localPackets.add(new CipherPacket(encrypt(identifier, jointPublicKey),
						encrypt(flag, jointPublicKey)));
				if (real) {
					identifiers.add(identifier);
					ownersByIdentifier.put(identifierKey, new Ownership<>(records.get(slot)));
				}
			}
			localIdentifiers.put(party, identifiers);
			packets.addAll(localPackets);
			this.network.send(party, firstMixer, encodePackets(localPackets));
		}

		for (int mixerIndex = 0; mixerIndex < participantOrder.size(); mixerIndex++) {
			String mixer = participantOrder.get(mixerIndex);
			Collections.shuffle(packets, this.random);
			List<CipherPacket> rerandomized = new ArrayList<>(packets.size());
			for (CipherPacket packet : packets) rerandomized.add(rerandomize(packet, jointPublicKey));
			packets = rerandomized;
			String recipient = mixerIndex + 1 < participantOrder.size()
					? participantOrder.get(mixerIndex + 1) : COMBINER;
			this.network.send(mixer, recipient, encodePackets(packets));
		}

		for (int decryptorIndex = 0; decryptorIndex < participantOrder.size(); decryptorIndex++) {
			String decryptor = participantOrder.get(decryptorIndex);
			BigInteger secret = secretKeyShares.get(decryptor);
			List<CipherPacket> partiallyDecrypted = new ArrayList<>(packets.size());
			for (CipherPacket packet : packets) {
				partiallyDecrypted.add(new CipherPacket(partialDecrypt(packet.identifier, secret),
						partialDecrypt(packet.validity, secret)));
			}
			packets = partiallyDecrypted;
			String recipient = decryptorIndex + 1 < participantOrder.size()
					? participantOrder.get(decryptorIndex + 1) : COMBINER;
			this.network.send(decryptor, recipient, encodePackets(packets));
		}

		List<Commitment> publicIdentifiers = new ArrayList<>();
		for (CipherPacket packet : packets) {
			if (packet.validity.second.equals(this.commiter.getG())) {
				publicIdentifiers.add(packet.identifier.second);
			} else if (!packet.validity.second.equals(this.commiter.getIdentity())) {
				throw new IllegalStateException("PAVU validity plaintext is not a bit");
			}
		}
		if (publicIdentifiers.size() != publicTotalRecords) {
			throw new IllegalStateException("PAVU real-record count differs from public total");
		}
		publicIdentifiers.sort(Comparator.comparing(SemiHonestCardinalityHidingPavu::pointKey));
		byte[] publicUnion = ProtocolWire.pointList(publicIdentifiers);
		for (String party : participantOrder) this.network.send(COMBINER, party, publicUnion);

		Map<String, Integer> positionByIdentifier = new HashMap<>();
		List<T> orderedRecords = new ArrayList<>();
		for (int position = 0; position < publicIdentifiers.size(); position++) {
			String key = pointKey(publicIdentifiers.get(position));
			positionByIdentifier.put(key, position);
			Ownership<T> ownership = ownersByIdentifier.get(key);
			if (ownership == null) throw new IllegalStateException("PAVU lost a real record during shuffle");
			orderedRecords.add(ownership.value);
		}
		Map<String, List<Integer>> positions = new HashMap<>();
		for (String party : participantOrder) {
			List<Integer> localPositions = new ArrayList<>();
			for (Commitment identifier : localIdentifiers.get(party)) {
				localPositions.add(positionByIdentifier.get(pointKey(identifier)));
			}
			positions.put(party, Collections.unmodifiableList(localPositions));
		}

		simulatePavuMerge(participantOrder, localRecords, positions, orderedRecords, publicTotalRecords);
		return new Result<>(orderedRecords, positions, publicCapacityPerParticipant,
				participantOrder.size() * publicCapacityPerParticipant);
	}

	@Override
	public String securityModel() {
		return "DDH_ELGAMAL_SHUFFLE_SEMI_HONEST_CARDINALITY_HIDING";
	}

	private <T> void simulatePavuMerge(List<String> parties, Map<String, List<T>> records,
			Map<String, List<Integer>> positions, List<T> expected, int vectorSize) {
		Map<String, List<Commitment>> aggregateShares = new HashMap<>();
		for (String receiver : parties) aggregateShares.put(receiver, identityVector(vectorSize));
		for (String sender : parties) {
			List<Commitment> sparse = identityVector(vectorSize);
			List<Integer> localPositions = positions.get(sender);
			for (int local = 0; local < localPositions.size(); local++) {
				sparse.set(localPositions.get(local), (Commitment) records.get(sender).get(local));
			}
			List<List<Commitment>> shares = new ArrayList<>();
			List<Commitment> shareSum = identityVector(vectorSize);
			for (int receiverIndex = 0; receiverIndex < parties.size() - 1; receiverIndex++) {
				List<Commitment> share = new ArrayList<>();
				for (int coordinate = 0; coordinate < vectorSize; coordinate++) {
					Commitment randomPoint = this.commiter.mulG(randomScalar());
					share.add(randomPoint);
					shareSum.set(coordinate, shareSum.get(coordinate).add(randomPoint));
				}
				shares.add(share);
			}
			List<Commitment> lastShare = new ArrayList<>();
			for (int coordinate = 0; coordinate < vectorSize; coordinate++) {
				lastShare.add(sparse.get(coordinate).sub(shareSum.get(coordinate)));
			}
			shares.add(lastShare);
			for (int receiverIndex = 0; receiverIndex < parties.size(); receiverIndex++) {
				String receiver = parties.get(receiverIndex);
				List<Commitment> share = shares.get(receiverIndex);
				if (!sender.equals(receiver)) this.network.send(sender, receiver, ProtocolWire.pointList(share));
				List<Commitment> aggregate = aggregateShares.get(receiver);
				for (int coordinate = 0; coordinate < vectorSize; coordinate++) {
					aggregate.set(coordinate, aggregate.get(coordinate).add(share.get(coordinate)));
				}
			}
		}

		List<Commitment> reconstructed = identityVector(vectorSize);
		for (String sender : parties) {
			List<Commitment> aggregate = aggregateShares.get(sender);
			byte[] encoded = ProtocolWire.pointList(aggregate);
			for (String receiver : parties) {
				if (!sender.equals(receiver)) this.network.send(sender, receiver, encoded);
			}
			for (int coordinate = 0; coordinate < vectorSize; coordinate++) {
				reconstructed.set(coordinate, reconstructed.get(coordinate).add(aggregate.get(coordinate)));
			}
		}
		for (int coordinate = 0; coordinate < vectorSize; coordinate++) {
			if (!reconstructed.get(coordinate).equals((Commitment) expected.get(coordinate))) {
				throw new IllegalStateException("PAVU additive merge failed at coordinate " + coordinate);
			}
		}
	}

	private Cipher encrypt(Commitment message, Commitment publicKey) {
		BigInteger randomness = randomScalar();
		return new Cipher(this.commiter.mulG(randomness), message.add(publicKey.mul(randomness)));
	}

	private CipherPacket rerandomize(CipherPacket packet, Commitment publicKey) {
		return new CipherPacket(rerandomize(packet.identifier, publicKey),
				rerandomize(packet.validity, publicKey));
	}

	private Cipher rerandomize(Cipher cipher, Commitment publicKey) {
		BigInteger randomness = randomScalar();
		return new Cipher(cipher.first.add(this.commiter.mulG(randomness)),
				cipher.second.add(publicKey.mul(randomness)));
	}

	private Cipher partialDecrypt(Cipher cipher, BigInteger secretShare) {
		return new Cipher(cipher.first, cipher.second.sub(cipher.first.mul(secretShare)));
	}

	private byte[] encodePackets(List<CipherPacket> packets) {
		List<Commitment> points = new ArrayList<>(packets.size() * 4);
		for (CipherPacket packet : packets) {
			points.add(packet.identifier.first);
			points.add(packet.identifier.second);
			points.add(packet.validity.first);
			points.add(packet.validity.second);
		}
		return ProtocolWire.pointList(points);
	}

	private List<Commitment> identityVector(int size) {
		List<Commitment> result = new ArrayList<>();
		for (int i = 0; i < size; i++) result.add(this.commiter.getIdentity());
		return result;
	}

	private BigInteger randomScalar() {
		BigInteger value;
		do { value = new BigInteger(this.fieldModulus.bitLength(), this.random); }
		while (value.compareTo(this.fieldModulus) >= 0);
		return value;
	}

	private BigInteger nonZeroRandomScalar() {
		BigInteger value;
		do { value = randomScalar(); } while (value.signum() == 0);
		return value;
	}

	private static String pointKey(Commitment point) {
		List<BigInteger> coordinates = point.getCoordList();
		return coordinates.get(0).toString(16) + ":" + coordinates.get(1).toString(16);
	}

	private static <T> void validate(List<String> parties, Map<String, List<T>> records,
			int total, int capacity) {
		if (parties == null || records == null || parties.size() < 3 || total <= 0 || capacity <= 0
				|| new HashSet<>(parties).size() != parties.size()) {
			throw new IllegalArgumentException("invalid semi-honest PAVU configuration");
		}
		int actual = 0;
		for (String party : parties) {
			List<T> local = records.get(party);
			if (local == null || local.size() > capacity) throw new IllegalArgumentException("PAVU capacity exceeded");
			actual += local.size();
		}
		if (actual != total) throw new IllegalArgumentException("PAVU private counts differ from public total");
	}

	private static final class Cipher {
		private final Commitment first;
		private final Commitment second;
		private Cipher(Commitment first, Commitment second) { this.first = first; this.second = second; }
	}

	private static final class CipherPacket {
		private final Cipher identifier;
		private final Cipher validity;
		private CipherPacket(Cipher identifier, Cipher validity) {
			this.identifier = identifier; this.validity = validity;
		}
	}

	private static final class Ownership<T> {
		private final T value;
		private Ownership(T value) { this.value = value; }
	}

	private static final class Result<T> implements Layout<T> {
		private final List<T> ordered;
		private final Map<String, List<Integer>> positions;
		private final int capacity;
		private final int inputSlots;
		private Result(List<T> ordered, Map<String, List<Integer>> positions, int capacity, int inputSlots) {
			this.ordered = Collections.unmodifiableList(new ArrayList<>(ordered));
			this.positions = Collections.unmodifiableMap(new HashMap<>(positions));
			this.capacity = capacity; this.inputSlots = inputSlots;
		}
		@Override public List<T> orderedRecords() { return this.ordered; }
		@Override public List<Integer> positionsFor(String participantId) {
			List<Integer> result = this.positions.get(participantId);
			if (result == null) throw new IllegalArgumentException("unknown participant " + participantId);
			return result;
		}
		@Override public int publicCapacityPerParticipant() { return this.capacity; }
		@Override public int fixedInputSlots() { return this.inputSlots; }
	}
}
