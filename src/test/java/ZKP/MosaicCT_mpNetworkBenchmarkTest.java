package ZKP;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.bouncycastle.math.ec.ECCurve;
import org.junit.Before;
import org.junit.Test;

import commitment.BouncyCommitment;
import commitment.Commitment;
import commitment.Commiter;
import config.BouncyKey;
import config.CommiterConfig;
import ringct.multiprover.MosaicCT_mp;
import ringct.multiprover.MosaicParticipant;
import ringct.multiprover.MosaicProtocolConfig;
import ringct.multiprover.PaillierBatchMtA;
import ringct.multiprover.SemiHonestCardinalityHidingPavu;
import ringct.multiprover.network.LoopbackTcpNetwork;
import structure.VectorP;

/** Four-party benchmark whose proving interval contains every online TCP frame. */
public class MosaicCT_mpNetworkBenchmarkTest {
	private final int iterations = Integer.getInteger("mosaic.iterations", 1);
	private final long latencyMillis = Long.getLong("mosaic.oneWayLatencyMs", 0L);
	private final int paillierBits = Integer.getInteger("mosaic.paillierBits", 1024);
	private final int paillierStatisticalBits = Integer.getInteger("mosaic.paillierStatisticalBits", 80);

	private Commiter commiter;
	private ECCurve curve;
	private BigInteger q;

	@Before
	public void init() {
		if (this.iterations <= 0) throw new IllegalArgumentException("mosaic.iterations must be positive");
		CommiterConfig.getInstance().init(new BouncyKey("bn128"));
		this.commiter = CommiterConfig.getInstance().getCommiter();
		BigInteger order = CommiterConfig.getInstance().getKey().getN();
		this.q = CommiterConfig.getInstance().getKey().getQ();
		this.curve = new ECCurve.Fp(this.q, BigInteger.ZERO, BigInteger.valueOf(3), order, null);
	}

	@Test
	public void benchmarkFourPartyMosaicCtIncludingTcpCommunication() {
		final int participantCount = 4;
		final int ringSize = 128;
		final int sourceCount = 8;
		final int targetCount = 8;
		final int beta = 64;
		List<String> partyIds = Arrays.asList("P1", "P2", "P3", "P4");
		List<String> nodes = new ArrayList<>(partyIds);
		nodes.add("COMBINER");
		Fixture fixture = fixture(ringSize, sourceCount, targetCount);
		VectorP ringGenerators = generators(ringSize, "ring");
		VectorP tagGeneratorsG = generators(sourceCount, "tagG");
		VectorP tagGeneratorsH = generators(sourceCount, "tagH");
		VectorP rangeGenerators = generators(targetCount * beta, "range");

		List<Long> proveNanos = new ArrayList<>();
		List<Long> verifyNanos = new ArrayList<>();
		List<Long> networkBytes = new ArrayList<>();
		List<Long> networkMessages = new ArrayList<>();
		int proofBytes = -1;
		try (LoopbackTcpNetwork network = new LoopbackTcpNetwork(nodes, this.latencyMillis)) {
			PaillierBatchMtA batchMtA = new PaillierBatchMtA(
					this.paillierBits, this.paillierStatisticalBits, network);
			batchMtA.prepareParticipants(partyIds);
			for (int iteration = 0; iteration < this.iterations; iteration++) {
				network.resetMetrics();
				long proveStart = System.nanoTime();
				MosaicCT_mp proof = new MosaicCT_mp(
						new MosaicProtocolConfig(beta, sourceCount, targetCount, 2, 2),
						ringGenerators, tagGeneratorsG, tagGeneratorsH, rangeGenerators,
						fixture.publicKeys, fixture.ringAmounts, fixture.participants,
						new SemiHonestCardinalityHidingPavu(network), batchMtA, network);
				long proveEnd = System.nanoTime();
				long verifyStart = System.nanoTime();
				boolean accepted = proof.verify();
				long verifyEnd = System.nanoTime();
				assertTrue(accepted);
				assertEquals(proof.proofSizeBytes(), proof.toByteArray().length);
				assertEquals(656, proof.responseDimension());
				assertEquals(656, proof.compressionDimension());
				proveNanos.add(proveEnd - proveStart);
				verifyNanos.add(verifyEnd - verifyStart);
				networkBytes.add(network.transmittedBytes());
				networkMessages.add(network.transmittedMessages());
				proofBytes = proof.proofSizeBytes();
			}
		}

		double proveMeanMs = mean(proveNanos) / 1_000_000.0;
		double verifyMeanMs = mean(verifyNanos) / 1_000_000.0;
		long meanNetworkBytes = Math.round(mean(networkBytes));
		long meanNetworkMessages = Math.round(mean(networkMessages));
		System.out.printf("MOSAIC_RESULT|M=%d|N=%d|K=%d|J=%d|beta=%d|samples=%d"
				+ "|proveMeanMs=%.5f|verifyMeanMs=%.5f|proofBytes=%d"
				+ "|networkBytes=%d|networkMessages=%d|oneWayLatencyMs=%d"
				+ "|paillierBits=%d|paillierStatisticalBits=%d"
				+ "|proofTimeIncludesOnlineTcp=true|paillierSetupExcluded=true%n",
				participantCount, ringSize, sourceCount, targetCount, beta, this.iterations,
				proveMeanMs, verifyMeanMs, proofBytes, meanNetworkBytes, meanNetworkMessages,
				this.latencyMillis, this.paillierBits, this.paillierStatisticalBits);
	}

	private Fixture fixture(int ringSize, int sourceCount, int targetCount) {
		List<BigInteger> secrets = IntStream.range(0, ringSize)
				.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
		List<Commitment> publicKeys = secrets.stream().map(this.commiter::mulG).collect(Collectors.toList());
		List<BigInteger> blindings = IntStream.range(0, ringSize)
				.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
		List<BigInteger> targetValues = IntStream.range(0, targetCount)
				.mapToObj(i -> BigInteger.valueOf(100L + i)).collect(Collectors.toList());
		BigInteger targetSum = targetValues.stream().reduce(BigInteger.ZERO, BigInteger::add);
		BigInteger baseInput = targetSum.divide(BigInteger.valueOf(sourceCount));
		List<BigInteger> inputValues = new ArrayList<>();
		for (int i = 0; i < sourceCount; i++) {
			inputValues.add(i + 1 == sourceCount
					? targetSum.subtract(baseInput.multiply(BigInteger.valueOf(sourceCount - 1L)))
					: baseInput);
		}
		List<Commitment> ringAmounts = new ArrayList<>();
		for (int i = 0; i < ringSize; i++) {
			BigInteger amount = i < sourceCount ? inputValues.get(i) : BigInteger.valueOf(i + 1L);
			ringAmounts.add(this.commiter.commitToA(amount, blindings.get(i)));
		}
		List<MosaicParticipant> participants = new ArrayList<>();
		for (int party = 0; party < 4; party++) {
			List<MosaicParticipant.Source> sources = new ArrayList<>();
			List<MosaicParticipant.Target> targets = new ArrayList<>();
			for (int local = 0; local < 2; local++) {
				int sourceIndex = party * 2 + local;
				sources.add(new MosaicParticipant.Source(sourceIndex,
						secrets.get(sourceIndex), blindings.get(sourceIndex)));
				int targetIndex = party * 2 + local;
				targets.add(new MosaicParticipant.Target(targetValues.get(targetIndex), this.commiter.rand()));
			}
			participants.add(new MosaicParticipant("P" + (party + 1), sources, targets));
		}
		return new Fixture(publicKeys, ringAmounts, participants);
	}

	private VectorP generators(int size, String domain) {
		return VectorP.from(IntStream.range(0, size)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(("MosaicNetwork/" + domain + "/" + i).hashCode()),
						this.curve, this.q))).collect(Collectors.toList()));
	}

	private static double mean(List<Long> values) {
		return values.stream().mapToDouble(Long::doubleValue).average().orElseThrow();
	}

	private static final class Fixture {
		private final List<Commitment> publicKeys;
		private final List<Commitment> ringAmounts;
		private final List<MosaicParticipant> participants;
		private Fixture(List<Commitment> publicKeys, List<Commitment> ringAmounts,
				List<MosaicParticipant> participants) {
			this.publicKeys = publicKeys;
			this.ringAmounts = ringAmounts;
			this.participants = participants;
		}
	}
}
