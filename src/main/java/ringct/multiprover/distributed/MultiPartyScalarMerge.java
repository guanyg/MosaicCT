package ringct.multiprover.distributed;

import java.io.IOException;
import java.io.Serializable;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import structure.VectorB;

/** PAVU.MergeZp using direct all-to-all additive shares. */
final class MultiPartyScalarMerge {
	private static final SecureRandom RANDOM = new SecureRandom();

	private MultiPartyScalarMerge() { }

	static VectorB execute(MosaicPeerNetwork network, String label,
			VectorB local, BigInteger modulus) throws IOException {
		List<List<BigInteger>> shares = split(local.getList(), network.participantCount(), modulus);
		for (int peer : network.peers()) {
			Map<String, Serializable> values = new HashMap<>();
			values.put("label", label);
			values.put("share", new ArrayList<>(shares.get(peer - 1)));
			network.send(peer, new MosaicWireMessage("SCALAR_MERGE_SHARE", values));
		}
		VectorB localAggregate = VectorB.from(shares.get(network.participantId() - 1), modulus);
		for (int peer : network.peers()) {
			MosaicWireMessage message = expect(network.receive(peer), "SCALAR_MERGE_SHARE", label);
			localAggregate = localAggregate.add(VectorB.from(integers(message, "share"), modulus));
		}
		if (network.isCombiner()) {
			VectorB result = localAggregate;
			for (int peer : network.peers()) {
				MosaicWireMessage aggregate = expect(network.receive(peer),
						"SCALAR_MERGE_AGGREGATE", label);
				result = result.add(VectorB.from(integers(aggregate, "aggregate"), modulus));
			}
			Map<String, Serializable> values = new HashMap<>();
			values.put("label", label);
			values.put("result", new ArrayList<>(result.getList()));
			network.broadcast(new MosaicWireMessage("SCALAR_MERGE_RESULT", values));
			return result;
		}
		Map<String, Serializable> aggregate = new HashMap<>();
		aggregate.put("label", label);
		aggregate.put("aggregate", new ArrayList<>(localAggregate.getList()));
		network.send(1, new MosaicWireMessage("SCALAR_MERGE_AGGREGATE", aggregate));
		MosaicWireMessage result = expect(network.receive(1), "SCALAR_MERGE_RESULT", label);
		return VectorB.from(integers(result, "result"), modulus);
	}

	private static List<List<BigInteger>> split(List<BigInteger> vector,
			int parties, BigInteger modulus) {
		List<List<BigInteger>> result = new ArrayList<>();
		for (int party = 0; party < parties; party++) result.add(new ArrayList<>());
		for (BigInteger value : vector) {
			BigInteger residual = value.mod(modulus);
			for (int party = 0; party < parties - 1; party++) {
				BigInteger share = randomScalar(modulus);
				result.get(party).add(share);
				residual = residual.subtract(share).mod(modulus);
			}
			result.get(parties - 1).add(residual);
		}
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
			throw new IOException("unexpected scalar merge message " + message.type);
		}
		return message;
	}

	@SuppressWarnings("unchecked")
	private static ArrayList<BigInteger> integers(MosaicWireMessage message, String name) {
		Serializable value = message.values.get(name);
		if (!(value instanceof ArrayList<?>)) throw new IllegalArgumentException("invalid scalar list " + name);
		return (ArrayList<BigInteger>) value;
	}
}
