package ringct.multiprover.distributed;

import java.io.FileInputStream;
import java.io.ObjectInputStream;
import java.io.Serializable;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import commitment.Commitment;
import commitment.Commiter;
import config.CommiterConfig;
import ringct.multiprover.MosaicCT_mp;
import structure.VectorB;
import structure.VectorP;
import utils.HashUtils;
import utils.ProtocolSizeMetrics;

/**
 * Multi-process, full-mesh MosaicCT_mp experiment entry point for the v2
 * protocol that mirrors the reformed MosaicCT_sp transcript:
 * (B0,Q) -> (y,eK) -> (F,Y) -> z -> Z -> c -> (M1,M2) -> d -> QA -> eA
 * -> (E,Fbal,TA) -> r -> lambda -> x -> compression.
 */
public final class MosaicWanExperiment {
	private MosaicWanExperiment() { }

	public static void main(String[] args) throws Exception {
		Map<String, String> options = options(args);
		int participant = participantNumber(required(options, "participant"));
		Path publicPath = Paths.get(required(options, "public"));
		Path privatePath = Paths.get(required(options, "private"));
		int iterations = Integer.parseInt(options.getOrDefault("iterations", "1"));
		int warmups = Integer.parseInt(options.getOrDefault("warmups", "0"));
		if (iterations < 1 || warmups < 0 || warmups >= iterations) {
			throw new IllegalArgumentException("iterations must exceed warmups");
		}
		MosaicPointCodec.initializeCommonParameters();
		MosaicExperimentFixture.PublicData publicData = read(publicPath,
				MosaicExperimentFixture.PublicData.class);
		MosaicExperimentFixture.PrivateData privateData = read(privatePath,
				MosaicExperimentFixture.PrivateData.class);
		if (!privateData.participantId.equals("P" + participant)) {
			throw new IllegalArgumentException("private witness does not belong to this participant");
		}
		Map<Integer, MosaicPeerNetwork.Endpoint> endpoints = endpoints(required(options, "peers"));
		if (endpoints.size() != publicData.participantCount) {
			throw new IllegalArgumentException("peer count does not match fixture M");
		}
		// Reusable public generators are prepared once, outside every proving interval,
		// and passed into the distributed prover just as they are for MosaicCT_sp.
		VectorP ringGenerators = MosaicPointCodec.generators(publicData.ringSize,
				"MosaicDistributed/ring");
		VectorP tagGeneratorsG = MosaicPointCodec.generators(publicData.sourceCount,
				"MosaicDistributed/tagG");
		VectorP tagGeneratorsH = MosaicPointCodec.generators(publicData.sourceCount,
				"MosaicDistributed/tagH");
		VectorP rangeGenerators = MosaicPointCodec.generators(
				publicData.targetCount * publicData.beta, "MosaicDistributed/range");
		try (MosaicPeerNetwork network = MosaicPeerNetwork.connect(participant, endpoints,
				fingerprint(publicData));
				MultiPartyPaillierMtA mta = new MultiPartyPaillierMtA(network,
					Integer.parseInt(options.getOrDefault("paillierBits", "2048")),
					Integer.parseInt(options.getOrDefault("statisticalBits", "128")))) {
			mta.setup();
			for (int iteration = 1; iteration <= iterations; iteration++) {
				runIteration(network, publicData, privateData, mta,
						ringGenerators, tagGeneratorsG, tagGeneratorsH, rangeGenerators,
						iteration, iterations, warmups);
			}
			if (network.isCombiner()) {
				network.broadcast(new MosaicWireMessage("DONE"));
			} else {
				expect(network.receive(1), "DONE");
			}
		}
	}

	private static void runIteration(MosaicPeerNetwork network,
			MosaicExperimentFixture.PublicData config,
			MosaicExperimentFixture.PrivateData witness, MultiPartyPaillierMtA mta,
			VectorP ringGenerators, VectorP tagGeneratorsG, VectorP tagGeneratorsH,
			VectorP rangeGenerators, int iteration, int iterations, int warmups) throws Exception {
		MosaicPeerNetwork.CounterSnapshot startCounters = network.snapshot();
		if (network.isCombiner()) {
			Map<String, Serializable> values = new HashMap<>();
			values.put("iteration", iteration);
			network.broadcast(new MosaicWireMessage("START", values));
		} else {
			MosaicWireMessage start = expect(network.receive(1), "START");
			if (start.get("iteration", Integer.class) != iteration) {
				throw new IllegalStateException("iteration mismatch");
			}
		}
		long proveStart = System.nanoTime();
		List<Commitment> publicKeys = MosaicPointCodec.decodeList(config.publicKeys);
		List<Commitment> ringAmounts = MosaicPointCodec.decodeList(config.ringAmounts);

		long pavuStart = System.nanoTime();
		MultiPartyPavu.Result tagLayout = MultiPartyPavu.execute(network,
				"tags/" + iteration, localTags(witness), config.sourceCapacity, config.sourceCount);
		MultiPartyPavu.Result targetLayout = MultiPartyPavu.execute(network,
				"targets/" + iteration, localTargets(witness), config.targetCapacity, config.targetCount);
		long pavuEnd = System.nanoTime();

		DistributedMosaicPartyState state = new DistributedMosaicPartyState(config, witness,
				ringGenerators, tagGeneratorsG, tagGeneratorsH, rangeGenerators,
				publicKeys, ringAmounts, tagLayout.publicRecords, targetLayout.publicRecords,
				tagLayout.localPositions, targetLayout.localPositions);
		long mtaStart = System.nanoTime();
		MultiPartyPaillierMtA.CrossTermShares crossTerms = mta.compute(
				state.m(), state.selection(), modulus());
		state.setCrossTermShares(crossTerms.q, crossTerms.thetaOne, crossTerms.thetaTwo);
		long mtaEnd = System.nanoTime();

		/* Round 1: (B0, Q) -> (y, eK). */
		DistributedMosaicPartyState.PointPair localInitial = state.initialMessage();
		DistributedMosaicPartyState.PointPair initial = aggregatePair(network,
				"ROUND_INITIAL_LOCAL", localInitial);
		BigInteger y, eK;
		Commitment B0 = null, Q = null;
		if (network.isCombiner()) {
			B0 = initial.first;
			Q = initial.second;
			y = challenge("MosaicCT_sp/v2/y", context(config),
					concat(publicKeys, tagLayout.publicRecords, ringAmounts,
							targetLayout.publicRecords), B0, Q);
			eK = challenge("MosaicCT_sp/v2/eK", y, null);
			network.broadcast(round("ROUND_YE", Arrays.asList(y, eK), B0, Q));
		} else {
			List<BigInteger> scalars = scalars(expect(network.receive(1), "ROUND_YE"));
			y = scalars.get(0);
			eK = scalars.get(1);
		}

		/* Round 2: (F, Y, FT) -> z. */
		DistributedMosaicPartyState.PointTriple localFY = new DistributedMosaicPartyState.PointTriple(
				state.fMessage(y, eK), state.yMessage(y), state.fTagMessage());
		DistributedMosaicPartyState.PointTriple fyAggregate = aggregateTriple(network,
				"ROUND_FY_LOCAL", localFY);
		BigInteger z;
		Commitment F = null, Y = null, FT = null;
		if (network.isCombiner()) {
			F = fyAggregate.first;
			Y = fyAggregate.second;
			FT = fyAggregate.third;
			VectorB yPowers = VectorB.powerNWithSeed(config.ringSize, y, y, modulus());
			z = challengeAvoidingPoles("MosaicCT_sp/v2/z", eK, yPowers, F, Y, FT);
			network.broadcast(round("ROUND_Z", z, F, Y, FT));
		} else {
			z = firstScalar(expect(network.receive(1), "ROUND_Z"));
		}

		/* Round 3: Z -> c. */
		Commitment localZ = state.zMessage(z);
		Commitment Z = aggregatePoint(network, "ROUND_Z_LOCAL", localZ);
		BigInteger c;
		if (network.isCombiner()) {
			c = challenge("MosaicCT_sp/v2/c", z, null, Z);
			network.broadcast(round("ROUND_C", c, Z));
		} else {
			c = firstScalar(expect(network.receive(1), "ROUND_C"));
		}

		/* Round 4: (M1, M2) -> d. */
		DistributedMosaicPartyState.PointPair localM = state.mMessage(c);
		DistributedMosaicPartyState.PointPair mAggregate = aggregatePair(network,
				"ROUND_M_LOCAL", localM);
		BigInteger d;
		Commitment M1 = null, M2 = null;
		if (network.isCombiner()) {
			M1 = mAggregate.first;
			M2 = mAggregate.second;
			d = challenge("MosaicCT_sp/v2/d", c, null, M1, M2);
			network.broadcast(round("ROUND_D", d, M1, M2));
		} else {
			d = firstScalar(expect(network.receive(1), "ROUND_D"));
		}

		/* Round 5a: QA -> eA. */
		Commitment localQA = state.qaMessage();
		Commitment QA = aggregatePoint(network, "ROUND_QA_LOCAL", localQA);
		BigInteger eA;
		if (network.isCombiner()) {
			eA = challenge("MosaicCT_sp/v3/eA", d, null, QA);
			network.broadcast(round("ROUND_EA", eA, QA));
		} else {
			eA = firstScalar(expect(network.receive(1), "ROUND_EA"));
		}

		/* Round 5b: (E, Fbal, TA) -> r. */
		DistributedMosaicPartyState.PointTriple localETA = new DistributedMosaicPartyState.PointTriple(
				state.eMessage(y, z, d), state.fbalMessage(d), state.taMessage(eA));
		DistributedMosaicPartyState.PointTriple etaAggregate = aggregateTriple(network,
				"ROUND_ETA_LOCAL", localETA);
		BigInteger r;
		Commitment E = null, Fbal = null, TA = null;
		if (network.isCombiner()) {
			E = etaAggregate.first;
			Fbal = etaAggregate.second;
			TA = etaAggregate.third;
			r = challenge("MosaicCT_sp/v3/r", eA, null, E, Fbal, TA);
			network.broadcast(round("ROUND_R", r, E, Fbal, TA));
		} else {
			r = firstScalar(expect(network.receive(1), "ROUND_R"));
		}

		/* Responses: clear ring vector plus six scalars; PAVU merges for the
		 * tagV/tagF/range response vectors. */
		DistributedMosaicPartyState.Response localResponse =
				state.response(r, eK, c, d, eA);
		VectorB tagV = MultiPartyScalarMerge.execute(network,
				"tagV-response/" + iteration, localResponse.sparseTagV, modulus());
		VectorB tagF = MultiPartyScalarMerge.execute(network,
				"tagF-response/" + iteration, localResponse.sparseTagF, modulus());
		VectorB zetaRange = MultiPartyScalarMerge.execute(network,
				"range-response/" + iteration, localResponse.sparseRange, modulus());
		AggregatedResponse response = aggregateResponse(network, localResponse);
		VectorB tagP = tagV.add(tagF);
		VectorB tagQ = tagV.sub(tagF);

		byte[] proofBytes = null;
		boolean accepted = false;
		long verifyNanos = 0L;
		if (network.isCombiner()) {
			MosaicCT_mp proof = MosaicCT_mp.fromAggregatedTranscript(ringGenerators,
					tagGeneratorsG, tagGeneratorsH, rangeGenerators, publicKeys,
					tagLayout.publicRecords, ringAmounts, targetLayout.publicRecords,
					config.beta, B0, Q, F, Y, FT, Z, M1, M2, QA, E, Fbal, TA,
					response.zetaR, zetaRange, tagP, tagQ, response.w, response.sK,
					response.xiBalance, response.sRange, response.rHatM, response.rS,
					config.participantCount,
					config.participantCount * (config.participantCount - 1) / 2);
			proofBytes = proof.toByteArray();
			Map<String, Serializable> finalProof = new HashMap<>();
			finalProof.put("proof", proofBytes);
			network.broadcast(new MosaicWireMessage("FINAL_PROOF", finalProof));
			for (int peer : network.peers()) expect(network.receive(peer), "FINAL_ACK");
			long proveEnd = System.nanoTime();
			long verifyStart = System.nanoTime();
			accepted = proof.verify();
			verifyNanos = System.nanoTime() - verifyStart;
			if (!accepted) throw new IllegalStateException("distributed MosaicCT_mp proof did not verify");
			MosaicPeerNetwork.CounterSnapshot beforeMetrics = network.snapshot();
			NetworkTotals totals = gatherNetworkTotals(network, startCounters, beforeMetrics);
			printResult(config, iteration, iterations, warmups, proveEnd - proveStart,
					verifyNanos, pavuEnd - pavuStart, mtaEnd - mtaStart,
					proofBytes.length, totals, accepted);
		} else {
			MosaicWireMessage finalProof = expect(network.receive(1), "FINAL_PROOF");
			if (finalProof.get("proof", byte[].class).length == 0) {
				throw new IllegalStateException("empty final proof broadcast");
			}
			network.send(1, new MosaicWireMessage("FINAL_ACK"));
			MosaicPeerNetwork.CounterSnapshot beforeMetrics = network.snapshot();
			sendNetworkMetrics(network, startCounters, beforeMetrics);
			System.out.printf("MOSAIC_PARTY_RESULT|participant=P%d|iteration=%d/%d|status=complete%n",
					network.participantId(), iteration, iterations);
		}
	}

	private static BigInteger context(MosaicExperimentFixture.PublicData config) {
		return HashUtils.hash(BigInteger.valueOf(config.ringSize),
				BigInteger.valueOf(config.sourceCount), BigInteger.valueOf(config.targetCount),
				BigInteger.valueOf(config.beta)).mod(modulus());
	}

	private static DistributedMosaicPartyState.PointPair aggregatePair(
			MosaicPeerNetwork network, String type,
			DistributedMosaicPartyState.PointPair local) throws Exception {
		if (!network.isCombiner()) {
			sendPair(network.channel(1), type, local);
			return null;
		}
		Commitment first = local.first;
		Commitment second = local.second;
		for (int peer : network.peers()) {
			DistributedMosaicPartyState.PointPair remote = receivePair(network.channel(peer), type);
			first = first.add(remote.first);
			second = second.add(remote.second);
		}
		return new DistributedMosaicPartyState.PointPair(first, second);
	}

	private static DistributedMosaicPartyState.PointTriple aggregateTriple(
			MosaicPeerNetwork network, String type,
			DistributedMosaicPartyState.PointTriple local) throws Exception {
		if (!network.isCombiner()) {
			Map<String, Serializable> values = new HashMap<>();
			values.put("first", MosaicPointCodec.encode(local.first));
			values.put("second", MosaicPointCodec.encode(local.second));
			values.put("third", MosaicPointCodec.encode(local.third));
			network.channel(1).send(new MosaicWireMessage(type, values));
			return null;
		}
		Commitment first = local.first;
		Commitment second = local.second;
		Commitment third = local.third;
		for (int peer : network.peers()) {
			MosaicWireMessage message = expect(network.channel(peer).receive(), type);
			first = first.add(MosaicPointCodec.decode(message.get("first", byte[].class)));
			second = second.add(MosaicPointCodec.decode(message.get("second", byte[].class)));
			third = third.add(MosaicPointCodec.decode(message.get("third", byte[].class)));
		}
		return new DistributedMosaicPartyState.PointTriple(first, second, third);
	}

	private static Commitment aggregatePoint(MosaicPeerNetwork network,
			String type, Commitment local) throws Exception {
		if (!network.isCombiner()) {
			network.send(1, pointMessage(type, local));
			return null;
		}
		Commitment result = local;
		for (int peer : network.peers()) result = result.add(receivePoint(network.channel(peer), type));
		return result;
	}

	private static AggregatedResponse aggregateResponse(MosaicPeerNetwork network,
			DistributedMosaicPartyState.Response local) throws Exception {
		if (!network.isCombiner()) {
			sendResponse(network.channel(1), local);
			return null;
		}
		VectorB zetaR = local.zetaR;
		BigInteger w = local.w;
		BigInteger sK = local.sK;
		BigInteger xiBalance = local.xiBalance;
		BigInteger sRange = local.sRange;
		BigInteger rHatM = local.rHatM;
		BigInteger rS = local.rS;
		for (int peer : network.peers()) {
			RemoteResponse remote = receiveResponse(network.channel(peer));
			zetaR = zetaR.add(remote.zetaR);
			w = w.add(remote.w).mod(modulus());
			sK = sK.add(remote.sK).mod(modulus());
			xiBalance = xiBalance.add(remote.xiBalance).mod(modulus());
			sRange = sRange.add(remote.sRange).mod(modulus());
			rHatM = rHatM.add(remote.rHatM).mod(modulus());
			rS = rS.add(remote.rS).mod(modulus());
		}
		return new AggregatedResponse(zetaR, w, sK, xiBalance, sRange, rHatM, rS);
	}

	private static NetworkTotals gatherNetworkTotals(MosaicPeerNetwork network,
			MosaicPeerNetwork.CounterSnapshot start,
			MosaicPeerNetwork.CounterSnapshot end) throws Exception {
		long combinerSent = end.sentBytes - start.sentBytes;
		long combinerReceived = end.receivedBytes - start.receivedBytes;
		long totalSent = combinerSent;
		long totalMessages = end.sentMessages - start.sentMessages;
		for (int peer : network.peers()) {
			MosaicWireMessage metrics = expect(network.receive(peer), "NETWORK_METRICS");
			totalSent += metrics.get("sentBytes", Long.class);
			totalMessages += metrics.get("sentMessages", Long.class);
		}
		return new NetworkTotals(combinerSent, combinerReceived, totalSent, totalMessages);
	}

	private static void sendNetworkMetrics(MosaicPeerNetwork network,
			MosaicPeerNetwork.CounterSnapshot start,
			MosaicPeerNetwork.CounterSnapshot end) throws Exception {
		Map<String, Serializable> values = new HashMap<>();
		values.put("sentBytes", end.sentBytes - start.sentBytes);
		values.put("receivedBytes", end.receivedBytes - start.receivedBytes);
		values.put("sentMessages", end.sentMessages - start.sentMessages);
		values.put("receivedMessages", end.receivedMessages - start.receivedMessages);
		network.send(1, new MosaicWireMessage("NETWORK_METRICS", values));
	}

	private static void printResult(MosaicExperimentFixture.PublicData config,
			int iteration, int iterations, int warmups, long proveNanos, long verifyNanos,
			long pavuNanos, long mtaNanos, int proofBytes, NetworkTotals totals,
			boolean accepted) {
		int transactionBytes = ProtocolSizeMetrics.mosaicCtSpTransactionEncodedBytes(
				config.ringSize, config.sourceCount, config.targetCount, config.beta);
		int normalizedBytes = ProtocolSizeMetrics.mosaicCtSpTransactionNormalizedBytes(
				config.ringSize, config.sourceCount, config.targetCount, config.beta);
		String sample = iteration <= warmups ? "warmup" : "formal";
		System.out.printf("MOSAIC_WAN_RESULT|iteration=%d/%d|sample=%s|M=%d|N=%d|K=%d|J=%d|beta=%d"
				+ "|proveMs=%.5f|pavuMs=%.5f|mtaMs=%.5f|verifyMs=%.5f|proofBytes=%d"
				+ "|transactionBytes=%d|normalizedTransactionBytes=%d|combinerSentBytes=%d"
				+ "|combinerReceivedBytes=%d|networkPayloadBytes=%d|networkMessages=%d|accepted=%s%n",
				iteration, iterations, sample, config.participantCount, config.ringSize,
				config.sourceCount, config.targetCount, config.beta,
				proveNanos / 1_000_000.0, pavuNanos / 1_000_000.0,
				mtaNanos / 1_000_000.0, verifyNanos / 1_000_000.0, proofBytes,
				transactionBytes, normalizedBytes, totals.combinerSentBytes,
				totals.combinerReceivedBytes, totals.networkPayloadBytes,
				totals.networkMessages, Boolean.toString(accepted));
	}

	private static List<Commitment> localTags(MosaicExperimentFixture.PrivateData witness) {
		Commiter commiter = CommiterConfig.getInstance().getCommiter();
		List<Commitment> result = new ArrayList<>();
		for (MosaicExperimentFixture.Source source : witness.sources) {
			result.add(commiter.mulTag(source.secretKey));
		}
		return result;
	}

	private static List<Commitment> localTargets(MosaicExperimentFixture.PrivateData witness) {
		Commiter commiter = CommiterConfig.getInstance().getCommiter();
		List<Commitment> result = new ArrayList<>();
		for (MosaicExperimentFixture.Target target : witness.targets) {
			result.add(commiter.commitToA(target.amount, target.amountBlinding));
		}
		return result;
	}

	private static BigInteger challengeAvoidingPoles(String domain, BigInteger previous,
			VectorB powers, Commitment... points) {
		BigInteger candidate = challenge(domain, previous, null, points);
		while (hasPole(powers, candidate)) {
			candidate = candidate.add(BigInteger.ONE).mod(modulus());
			if (candidate.signum() == 0) candidate = BigInteger.ONE;
		}
		return candidate;
	}

	private static boolean hasPole(VectorB powers, BigInteger candidate) {
		for (BigInteger power : powers.getList()) {
			if (power.add(candidate).mod(modulus()).signum() == 0) return true;
		}
		return false;
	}

	private static BigInteger challenge(String domain, BigInteger previous,
			List<Commitment> prefix, Commitment... commitments) {
		List<BigInteger> transcript = new ArrayList<>();
		transcript.add(HashUtils.hash(domain).mod(modulus()));
		transcript.add(previous.mod(modulus()));
		if (prefix != null) for (Commitment point : prefix) transcript.addAll(point.getCoordList());
		for (Commitment point : commitments) transcript.addAll(point.getCoordList());
		BigInteger result = HashUtils.hash(transcript).mod(modulus());
		return result.signum() == 0 ? BigInteger.ONE : result;
	}

	@SafeVarargs
	private static List<Commitment> concat(List<Commitment>... lists) {
		List<Commitment> result = new ArrayList<>();
		for (List<Commitment> list : lists) result.addAll(list);
		return result;
	}

	private static void sendPair(MosaicWireChannel channel, String type,
			DistributedMosaicPartyState.PointPair pair) throws Exception {
		Map<String, Serializable> values = new HashMap<>();
		values.put("first", MosaicPointCodec.encode(pair.first));
		values.put("second", MosaicPointCodec.encode(pair.second));
		channel.send(new MosaicWireMessage(type, values));
	}

	private static DistributedMosaicPartyState.PointPair receivePair(
			MosaicWireChannel channel, String type) throws Exception {
		MosaicWireMessage message = expect(channel.receive(), type);
		return new DistributedMosaicPartyState.PointPair(
				MosaicPointCodec.decode(message.get("first", byte[].class)),
				MosaicPointCodec.decode(message.get("second", byte[].class)));
	}

	private static MosaicWireMessage pointMessage(String type, Commitment point) {
		Map<String, Serializable> values = new HashMap<>();
		values.put("point", MosaicPointCodec.encode(point));
		return new MosaicWireMessage(type, values);
	}

	private static Commitment receivePoint(MosaicWireChannel channel, String type) throws Exception {
		MosaicWireMessage message = expect(channel.receive(), type);
		return MosaicPointCodec.decode(message.get("point", byte[].class));
	}

	private static MosaicWireMessage round(String type, BigInteger scalar, Commitment... points) {
		return round(type, Arrays.asList(scalar), points);
	}

	private static MosaicWireMessage round(String type, List<BigInteger> scalars,
			Commitment... points) {
		Map<String, Serializable> values = new HashMap<>();
		values.put("scalars", new ArrayList<>(scalars));
		values.put("points", MosaicPointCodec.encodeList(Arrays.asList(points)));
		return new MosaicWireMessage(type, values);
	}

	@SuppressWarnings("unchecked")
	private static List<BigInteger> scalars(MosaicWireMessage message) {
		return (ArrayList<BigInteger>) message.values.get("scalars");
	}

	private static BigInteger firstScalar(MosaicWireMessage message) {
		return scalars(message).get(0);
	}

	private static void sendResponse(MosaicWireChannel channel,
			DistributedMosaicPartyState.Response response) throws Exception {
		Map<String, Serializable> values = new HashMap<>();
		values.put("zetaR", new ArrayList<>(response.zetaR.getList()));
		values.put("w", response.w);
		values.put("sK", response.sK);
		values.put("xiBalance", response.xiBalance);
		values.put("sRange", response.sRange);
		values.put("rHatM", response.rHatM);
		values.put("rS", response.rS);
		channel.send(new MosaicWireMessage("ROUND_RESPONSE_LOCAL", values));
	}

	@SuppressWarnings("unchecked")
	private static RemoteResponse receiveResponse(MosaicWireChannel channel) throws Exception {
		MosaicWireMessage message = expect(channel.receive(), "ROUND_RESPONSE_LOCAL");
		return new RemoteResponse(VectorB.from(
				(ArrayList<BigInteger>) message.values.get("zetaR"), modulus()),
				message.get("w", BigInteger.class), message.get("sK", BigInteger.class),
				message.get("xiBalance", BigInteger.class),
				message.get("sRange", BigInteger.class),
				message.get("rHatM", BigInteger.class),
				message.get("rS", BigInteger.class));
	}

	private static MosaicWireMessage expect(MosaicWireMessage message, String type) {
		if (!type.equals(message.type)) {
			throw new IllegalStateException("expected " + type + " but received " + message.type);
		}
		return message;
	}

	private static String fingerprint(MosaicExperimentFixture.PublicData config) throws Exception {
		MessageDigest digest = MessageDigest.getInstance("SHA-256");
		for (int value : new int[] {config.participantCount, config.ringSize,
				config.sourceCount, config.targetCount, config.beta,
				config.sourceCapacity, config.targetCapacity}) {
			digest.update(ByteBuffer.allocate(4).putInt(value).array());
		}
		for (byte[] point : config.publicKeys) digest.update(point);
		for (byte[] point : config.ringAmounts) digest.update(point);
		return Base64.getEncoder().encodeToString(digest.digest());
	}

	private static Map<Integer, MosaicPeerNetwork.Endpoint> endpoints(String specification) {
		Map<Integer, MosaicPeerNetwork.Endpoint> result = new HashMap<>();
		for (String entry : specification.split(",")) {
			String[] idAndAddress = entry.split("=", 2);
			if (idAndAddress.length != 2) throw new IllegalArgumentException("invalid peer entry " + entry);
			int id = participantNumber(idAndAddress[0]);
			int colon = idAndAddress[1].lastIndexOf(':');
			if (colon <= 0) throw new IllegalArgumentException("peer endpoint requires host:port");
			String host = idAndAddress[1].substring(0, colon);
			int port = Integer.parseInt(idAndAddress[1].substring(colon + 1));
			if (result.put(id, new MosaicPeerNetwork.Endpoint(host, port)) != null) {
				throw new IllegalArgumentException("duplicate participant P" + id);
			}
		}
		return result;
	}

	private static int participantNumber(String participant) {
		if (participant == null || !participant.matches("P[1-9][0-9]*")) {
			throw new IllegalArgumentException("participant must be P1, P2, ...");
		}
		return Integer.parseInt(participant.substring(1));
	}

	private static BigInteger modulus() {
		return CommiterConfig.getInstance().getKey().getN();
	}

	private static Map<String, String> options(String[] args) {
		Map<String, String> result = new HashMap<>();
		for (String argument : args) {
			if (!argument.startsWith("--") || !argument.contains("=")) {
				throw new IllegalArgumentException("arguments must use --name=value");
			}
			String[] pair = argument.substring(2).split("=", 2);
			result.put(pair[0], pair[1]);
		}
		return result;
	}

	private static String required(Map<String, String> options, String name) {
		String value = options.get(name);
		if (value == null || value.isEmpty()) throw new IllegalArgumentException("missing --" + name);
		return value;
	}

	private static <T> T read(Path path, Class<T> type) throws Exception {
		try (ObjectInputStream input = new ObjectInputStream(new FileInputStream(path.toFile()))) {
			return type.cast(input.readObject());
		}
	}

	private static final class RemoteResponse {
		final VectorB zetaR;
		final BigInteger w;
		final BigInteger sK;
		final BigInteger xiBalance;
		final BigInteger sRange;
		final BigInteger rHatM;
		final BigInteger rS;
		RemoteResponse(VectorB zetaR, BigInteger w, BigInteger sK,
				BigInteger xiBalance, BigInteger sRange, BigInteger rHatM, BigInteger rS) {
			this.zetaR = zetaR;
			this.w = w;
			this.sK = sK;
			this.xiBalance = xiBalance;
			this.sRange = sRange;
			this.rHatM = rHatM;
			this.rS = rS;
		}
	}

	private static final class AggregatedResponse {
		final VectorB zetaR;
		final BigInteger w;
		final BigInteger sK;
		final BigInteger xiBalance;
		final BigInteger sRange;
		final BigInteger rHatM;
		final BigInteger rS;
		AggregatedResponse(VectorB zetaR, BigInteger w, BigInteger sK,
				BigInteger xiBalance, BigInteger sRange, BigInteger rHatM, BigInteger rS) {
			this.zetaR = zetaR;
			this.w = w;
			this.sK = sK;
			this.xiBalance = xiBalance;
			this.sRange = sRange;
			this.rHatM = rHatM;
			this.rS = rS;
		}
	}

	private static final class NetworkTotals {
		final long combinerSentBytes;
		final long combinerReceivedBytes;
		final long networkPayloadBytes;
		final long networkMessages;
		NetworkTotals(long combinerSentBytes, long combinerReceivedBytes,
				long networkPayloadBytes, long networkMessages) {
			this.combinerSentBytes = combinerSentBytes;
			this.combinerReceivedBytes = combinerReceivedBytes;
			this.networkPayloadBytes = networkPayloadBytes;
			this.networkMessages = networkMessages;
		}
	}
}
