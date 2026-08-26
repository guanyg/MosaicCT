package ringct.multiprover.distributed;

import java.io.IOException;
import java.io.Serializable;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import commitment.Commitment;
import commitment.Commiter;
import config.CommiterConfig;

/** Full-mesh PAVU Index and MergeG for an arbitrary number of participants. */
final class MultiPartyPavu {
	private static final SecureRandom RANDOM = new SecureRandom();

	private MultiPartyPavu() { }

	static final class Result {
		final List<Commitment> publicRecords;
		final List<Integer> localPositions;
		Result(List<Commitment> publicRecords, List<Integer> localPositions) {
			this.publicRecords = publicRecords;
			this.localPositions = localPositions;
		}
	}

	static Result execute(MosaicPeerNetwork network, String label,
			List<Commitment> localRecords, int capacity, int total) throws IOException {
		if (localRecords.size() > capacity) throw new IllegalArgumentException(label + " capacity exceeded");
		Commiter commiter = CommiterConfig.getInstance().getCommiter();
		BigInteger modulus = CommiterConfig.getInstance().getKey().getN();
		BigInteger secret = randomScalar(modulus);
		Commitment publicShare = commiter.mulG(secret);
		Map<Integer, Commitment> publicShares = new HashMap<>();
		publicShares.put(network.participantId(), publicShare);
		Map<String, Serializable> keyValues = new HashMap<>();
		keyValues.put("label", label);
		keyValues.put("publicShare", MosaicPointCodec.encode(publicShare));
		for (int peer : network.peers()) {
			network.send(peer, new MosaicWireMessage("PAVU_KEY_SHARE", keyValues));
		}
		for (int peer : network.peers()) {
			MosaicWireMessage message = expect(network.receive(peer), "PAVU_KEY_SHARE", label);
			publicShares.put(peer, MosaicPointCodec.decode(message.get("publicShare", byte[].class)));
		}
		Commitment jointKey = commiter.getIdentity();
		for (int id = 1; id <= network.participantCount(); id++) jointKey = jointKey.add(publicShares.get(id));

		List<Commitment> localIdentifiers = new ArrayList<>();
		List<Packet> localPackets = encryptLocal(localRecords.size(), capacity, jointKey, localIdentifiers);
		List<Commitment> publicIdentifiers;
		if (network.isCombiner()) {
			List<Packet> packets = new ArrayList<>(localPackets);
			for (int peer : network.peers()) {
				MosaicWireMessage submission = expect(network.receive(peer), "PAVU_SUBMIT", label);
				packets.addAll(packets(submission, "packets"));
			}
			packets = mix(packets, jointKey);
			for (int peer : network.peers()) {
				network.send(peer, packetMessage("PAVU_MIX", label, packets));
				packets = packets(expect(network.receive(peer), "PAVU_MIX_REPLY", label), "packets");
			}
			for (int peer : network.peers()) {
				network.send(peer, packetMessage("PAVU_PARTIAL", label, packets));
				packets = packets(expect(network.receive(peer), "PAVU_PARTIAL_REPLY", label), "packets");
			}
			publicIdentifiers = decryptAndFilter(packets, secret, total);
			Map<String, Serializable> result = new HashMap<>();
			result.put("label", label);
			result.put("identifiers", MosaicPointCodec.encodeList(publicIdentifiers));
			network.broadcast(new MosaicWireMessage("PAVU_INDEX_RESULT", result));
		} else {
			network.send(1, packetMessage("PAVU_SUBMIT", label, localPackets));
			MosaicWireMessage mixRequest = expect(network.receive(1), "PAVU_MIX", label);
			network.send(1, packetMessage("PAVU_MIX_REPLY", label,
					mix(packets(mixRequest, "packets"), jointKey)));
			MosaicWireMessage partialRequest = expect(network.receive(1), "PAVU_PARTIAL", label);
			List<Packet> partial = new ArrayList<>();
			for (Packet packet : packets(partialRequest, "packets")) {
				partial.add(new Packet(partialDecrypt(packet.identifier, secret),
						partialDecrypt(packet.validity, secret)));
			}
			network.send(1, packetMessage("PAVU_PARTIAL_REPLY", label, partial));
			MosaicWireMessage index = expect(network.receive(1), "PAVU_INDEX_RESULT", label);
			publicIdentifiers = MosaicPointCodec.decodeList(pointList(index, "identifiers"));
		}
		List<Integer> localPositions = locate(localIdentifiers, positions(publicIdentifiers));
		List<Commitment> merged = mergeGroup(network, label,
				sparse(localRecords, localPositions, total));
		return new Result(merged, localPositions);
	}

	private static List<Commitment> mergeGroup(MosaicPeerNetwork network, String label,
			List<Commitment> localSparse) throws IOException {
		List<List<Commitment>> shares = split(localSparse, network.participantCount());
		for (int peer : network.peers()) {
			Map<String, Serializable> values = new HashMap<>();
			values.put("label", label);
			values.put("share", MosaicPointCodec.encodeList(shares.get(peer - 1)));
			network.send(peer, new MosaicWireMessage("PAVU_MERGE_SHARE", values));
		}
		List<Commitment> localAggregate = new ArrayList<>(shares.get(network.participantId() - 1));
		for (int peer : network.peers()) {
			MosaicWireMessage message = expect(network.receive(peer), "PAVU_MERGE_SHARE", label);
			localAggregate = add(localAggregate,
					MosaicPointCodec.decodeList(pointList(message, "share")));
		}
		if (network.isCombiner()) {
			List<Commitment> result = localAggregate;
			for (int peer : network.peers()) {
				MosaicWireMessage aggregate = expect(network.receive(peer), "PAVU_MERGE_AGGREGATE", label);
				result = add(result, MosaicPointCodec.decodeList(pointList(aggregate, "aggregate")));
			}
			Map<String, Serializable> values = new HashMap<>();
			values.put("label", label);
			values.put("records", MosaicPointCodec.encodeList(result));
			network.broadcast(new MosaicWireMessage("PAVU_RESULT", values));
			return result;
		}
		Map<String, Serializable> values = new HashMap<>();
		values.put("label", label);
		values.put("aggregate", MosaicPointCodec.encodeList(localAggregate));
		network.send(1, new MosaicWireMessage("PAVU_MERGE_AGGREGATE", values));
		MosaicWireMessage result = expect(network.receive(1), "PAVU_RESULT", label);
		return MosaicPointCodec.decodeList(pointList(result, "records"));
	}

	private static List<Commitment> decryptAndFilter(List<Packet> packets,
			BigInteger combinerSecret, int total) {
		Commiter commiter = CommiterConfig.getInstance().getCommiter();
		List<Commitment> result = new ArrayList<>();
		for (Packet packet : packets) {
			Cipher identifier = partialDecrypt(packet.identifier, combinerSecret);
			Cipher validity = partialDecrypt(packet.validity, combinerSecret);
			if (validity.second.equals(commiter.getG())) {
				result.add(identifier.second);
			} else if (!validity.second.equals(commiter.getIdentity())) {
				throw new IllegalStateException("invalid PAVU validity plaintext");
			}
		}
		if (result.size() != total) throw new IllegalStateException("PAVU total mismatch");
		result.sort(Comparator.comparing(MultiPartyPavu::pointKey));
		return result;
	}

	private static List<Packet> encryptLocal(int realCount, int capacity,
			Commitment jointKey, List<Commitment> realIdentifiers) {
		Commiter commiter = CommiterConfig.getInstance().getCommiter();
		List<Packet> packets = new ArrayList<>();
		for (int slot = 0; slot < capacity; slot++) {
			Commitment identifier = commiter.mulG(nonZeroScalar());
			boolean real = slot < realCount;
			if (real) realIdentifiers.add(identifier);
			packets.add(new Packet(encrypt(identifier, jointKey),
					encrypt(real ? commiter.getG() : commiter.getIdentity(), jointKey)));
		}
		return packets;
	}

	private static Cipher encrypt(Commitment message, Commitment publicKey) {
		Commiter commiter = CommiterConfig.getInstance().getCommiter();
		BigInteger randomness = randomScalar(CommiterConfig.getInstance().getKey().getN());
		return new Cipher(commiter.mulG(randomness), message.add(publicKey.mul(randomness)));
	}

	private static List<Packet> mix(List<Packet> packets, Commitment publicKey) {
		List<Packet> shuffled = new ArrayList<>(packets);
		Collections.shuffle(shuffled, RANDOM);
		List<Packet> result = new ArrayList<>();
		for (Packet packet : shuffled) {
			result.add(new Packet(rerandomize(packet.identifier, publicKey),
					rerandomize(packet.validity, publicKey)));
		}
		return result;
	}

	private static Cipher rerandomize(Cipher cipher, Commitment publicKey) {
		Commiter commiter = CommiterConfig.getInstance().getCommiter();
		BigInteger randomness = randomScalar(CommiterConfig.getInstance().getKey().getN());
		return new Cipher(cipher.first.add(commiter.mulG(randomness)),
				cipher.second.add(publicKey.mul(randomness)));
	}

	private static Cipher partialDecrypt(Cipher cipher, BigInteger secret) {
		return new Cipher(cipher.first, cipher.second.sub(cipher.first.mul(secret)));
	}

	private static List<List<Commitment>> split(List<Commitment> vector, int parties) {
		Commiter commiter = CommiterConfig.getInstance().getCommiter();
		BigInteger modulus = CommiterConfig.getInstance().getKey().getN();
		List<List<Commitment>> result = new ArrayList<>();
		for (int party = 0; party < parties; party++) result.add(new ArrayList<>());
		for (Commitment value : vector) {
			Commitment residual = value;
			for (int party = 0; party < parties - 1; party++) {
				Commitment share = commiter.mulG(randomScalar(modulus));
				result.get(party).add(share);
				residual = residual.sub(share);
			}
			result.get(parties - 1).add(residual);
		}
		return result;
	}

	private static List<Commitment> sparse(List<Commitment> records,
			List<Integer> positions, int size) {
		Commiter commiter = CommiterConfig.getInstance().getCommiter();
		List<Commitment> result = new ArrayList<>();
		for (int i = 0; i < size; i++) result.add(commiter.getIdentity());
		for (int i = 0; i < records.size(); i++) result.set(positions.get(i), records.get(i));
		return result;
	}

	private static List<Commitment> add(List<Commitment> left, List<Commitment> right) {
		if (left.size() != right.size()) throw new IllegalArgumentException("PAVU dimensions differ");
		List<Commitment> result = new ArrayList<>();
		for (int i = 0; i < left.size(); i++) result.add(left.get(i).add(right.get(i)));
		return result;
	}

	private static Map<String, Integer> positions(List<Commitment> identifiers) {
		Map<String, Integer> result = new HashMap<>();
		for (int i = 0; i < identifiers.size(); i++) {
			String key = pointKey(identifiers.get(i));
			if (result.put(key, i) != null) throw new IllegalStateException("duplicate PAVU identifier");
		}
		return result;
	}

	private static List<Integer> locate(List<Commitment> local,
			Map<String, Integer> positions) {
		List<Integer> result = new ArrayList<>();
		for (Commitment identifier : local) {
			Integer position = positions.get(pointKey(identifier));
			if (position == null) throw new IllegalStateException("PAVU lost a local identifier");
			result.add(position);
		}
		return result;
	}

	private static String pointKey(Commitment point) {
		return java.util.Base64.getEncoder().encodeToString(MosaicPointCodec.encode(point));
	}

	private static BigInteger nonZeroScalar() {
		BigInteger result;
		do { result = randomScalar(CommiterConfig.getInstance().getKey().getN()); }
		while (result.signum() == 0);
		return result;
	}

	private static BigInteger randomScalar(BigInteger modulus) {
		BigInteger result;
		do { result = new BigInteger(modulus.bitLength(), RANDOM); }
		while (result.compareTo(modulus) >= 0);
		return result;
	}

	private static MosaicWireMessage expect(MosaicWireMessage message,
			String type, String label) throws IOException {
		if (!type.equals(message.type) || !label.equals(message.get("label", String.class))) {
			throw new IOException("expected " + type + "/" + label + " but received " + message.type);
		}
		return message;
	}

	private static MosaicWireMessage packetMessage(String type, String label,
			List<Packet> packets) {
		Map<String, Serializable> values = packetValues("packets", packets);
		values.put("label", label);
		return new MosaicWireMessage(type, values);
	}

	private static Map<String, Serializable> packetValues(String name, List<Packet> packets) {
		ArrayList<byte[]> encoded = new ArrayList<>();
		for (Packet packet : packets) {
			encoded.add(MosaicPointCodec.encode(packet.identifier.first));
			encoded.add(MosaicPointCodec.encode(packet.identifier.second));
			encoded.add(MosaicPointCodec.encode(packet.validity.first));
			encoded.add(MosaicPointCodec.encode(packet.validity.second));
		}
		Map<String, Serializable> result = new HashMap<>();
		result.put(name, encoded);
		return result;
	}

	@SuppressWarnings("unchecked")
	private static ArrayList<byte[]> pointList(MosaicWireMessage message, String name) {
		Serializable value = message.values.get(name);
		if (!(value instanceof ArrayList<?>)) throw new IllegalArgumentException("invalid point list " + name);
		return (ArrayList<byte[]>) value;
	}

	private static List<Packet> packets(MosaicWireMessage message, String name) {
		ArrayList<byte[]> encoded = pointList(message, name);
		if (encoded.size() % 4 != 0) throw new IllegalArgumentException("invalid PAVU packet list");
		List<Packet> result = new ArrayList<>();
		for (int i = 0; i < encoded.size(); i += 4) {
			result.add(new Packet(new Cipher(MosaicPointCodec.decode(encoded.get(i)),
					MosaicPointCodec.decode(encoded.get(i + 1))),
					new Cipher(MosaicPointCodec.decode(encoded.get(i + 2)),
							MosaicPointCodec.decode(encoded.get(i + 3)))));
		}
		return result;
	}

	private static final class Cipher {
		final Commitment first;
		final Commitment second;
		Cipher(Commitment first, Commitment second) { this.first = first; this.second = second; }
	}

	private static final class Packet {
		final Cipher identifier;
		final Cipher validity;
		Packet(Cipher identifier, Cipher validity) { this.identifier = identifier; this.validity = validity; }
	}
}
