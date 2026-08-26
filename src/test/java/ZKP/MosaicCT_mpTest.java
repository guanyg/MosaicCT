package ZKP;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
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
import ringct.multiprover.BatchMtA;
import ringct.multiprover.IdealBatchMtA;
import ringct.multiprover.IdealCardinalityHidingPavu;
import ringct.multiprover.MosaicCT_mp;
import ringct.multiprover.MosaicExecutionReport;
import ringct.multiprover.MosaicParticipant;
import ringct.multiprover.MosaicProtocolConfig;
import ringct.multiprover.PaillierBatchMtA;
import ringct.multiprover.PositionAwareVectorUnion;
import ringct.multiprover.SemiHonestCardinalityHidingPavu;
import ringct.multiprover.network.LoopbackTcpNetwork;
import ringct.multiprover.network.NoOpProtocolNetwork;
import ringct.multiprover.network.ProtocolNetwork;
import structure.VectorP;

public class MosaicCT_mpTest {
	private Commiter commiter;
	private ECCurve curve;
	private BigInteger q;
	private BigInteger order;

	@Before
	public void init() {
		CommiterConfig.getInstance().init(new BouncyKey("bn128"));
		this.commiter = CommiterConfig.getInstance().getCommiter();
		this.order = CommiterConfig.getInstance().getKey().getN();
		this.q = CommiterConfig.getInstance().getKey().getQ();
		this.curve = new ECCurve.Fp(this.q, BigInteger.ZERO, BigInteger.valueOf(3), this.order, null);
	}

	@Test
	public void threePartyCompleteFourPartProofVerifies() {
		Fixture fixture = fixture(Arrays.asList(9, 10, 11), Arrays.asList(10, 10, 10));
		MosaicCT_mp proof = fixture.prove(new IdealBatchMtA());
		assertTrue(proof.verify());
		assertEquals(26, proof.responseDimension());
		assertEquals(26, proof.compressionDimension());
		assertEquals(0, proof.compressionPaddingSize());
		assertEquals(33, proof.proofElementCount());
		assertEquals(1076, proof.proofSizeBytes());
		assertEquals(proof.proofSizeBytes(), proof.toByteArray().length);

		MosaicExecutionReport report = proof.executionReport();
		assertEquals(3, report.participantCount());
		assertEquals(3, report.pairCount());
		assertEquals(72, report.mtaCoordinateCount());
		assertEquals(6, report.sourcePavuInputSlots());
		assertEquals(6, report.targetPavuInputSlots());
		assertEquals("IDEAL_FUNCTIONALITY_FOR_LOCAL_TESTS", report.mtaSecurityModel());
	}

	@Test
	public void balanceProofRejectsDifferentInputAndOutputTotals() {
		Fixture fixture = fixture(Arrays.asList(9, 10, 11), Arrays.asList(10, 10, 9));
		assertFalse(fixture.prove(new IdealBatchMtA()).verify());
	}

	@Test
	public void rangeProofRejectsAmountOutsideBetaBits() {
		Fixture fixture = fixture(Arrays.asList(9, 10, 11), Arrays.asList(16, 7, 7));
		assertFalse(fixture.prove(new IdealBatchMtA()).verify());
	}

	@Test
	public void membershipAndTagProofRejectsWrongSecret() {
		Fixture fixture = fixture(Arrays.asList(9, 10, 11), Arrays.asList(10, 10, 10));
		MosaicParticipant original = fixture.participants.get(1);
		MosaicParticipant.Source source = original.sources().get(0);
		MosaicParticipant wrong = new MosaicParticipant(original.id(), Arrays.asList(
				new MosaicParticipant.Source(source.ringIndex(), source.secretKey().add(BigInteger.ONE),
						source.amountBlinding())), original.targets());
		fixture.participants.set(1, wrong);
		assertFalse(fixture.prove(new IdealBatchMtA()).verify());
	}

	@Test
	public void participantCountScalesToFourWithoutProtocolChanges() {
		Fixture fixture = fixture(Arrays.asList(4, 4, 4, 4), Arrays.asList(4, 4, 4, 4));
		MosaicCT_mp proof = fixture.prove(new IdealBatchMtA());
		assertTrue(proof.verify());
		assertEquals(4, proof.executionReport().participantCount());
		assertEquals(6, proof.executionReport().pairCount());
	}

	@Test
	public void unevenPrivateInputAndOutputCountsUseTheSameFixedPavuSchedule() {
		int ringSize = 8;
		int beta = 4;
		List<BigInteger> secrets = IntStream.range(0, ringSize)
				.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
		List<Commitment> publicKeys = secrets.stream().map(this.commiter::mulG).collect(Collectors.toList());
		List<BigInteger> blindings = IntStream.range(0, ringSize)
				.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
		List<Commitment> ringAmounts = new ArrayList<>();
		for (int i = 0; i < ringSize; i++) {
			int amount = i == 1 ? 5 : i == 3 ? 6 : i == 5 ? 7 : i + 1;
			ringAmounts.add(this.commiter.commitToA(BigInteger.valueOf(amount), blindings.get(i)));
		}
		MosaicParticipant p1 = new MosaicParticipant("P1", Arrays.asList(
				new MosaicParticipant.Source(1, secrets.get(1), blindings.get(1)),
				new MosaicParticipant.Source(3, secrets.get(3), blindings.get(3))),
				Collections.emptyList());
		MosaicParticipant p2 = new MosaicParticipant("P2", Arrays.asList(
				new MosaicParticipant.Source(5, secrets.get(5), blindings.get(5))), Arrays.asList(
						new MosaicParticipant.Target(BigInteger.valueOf(4), this.commiter.rand()),
						new MosaicParticipant.Target(BigInteger.valueOf(6), this.commiter.rand())));
		MosaicParticipant p3 = new MosaicParticipant("P3", Collections.emptyList(), Arrays.asList(
				new MosaicParticipant.Target(BigInteger.valueOf(8), this.commiter.rand())));
		List<MosaicParticipant> uneven = new ArrayList<>(Arrays.asList(p1, p2, p3));
		MosaicCT_mp proof = new MosaicCT_mp(new MosaicProtocolConfig(beta, 3, 3, 2, 2),
				generators(ringSize, "ring-uneven"), generators(3, "tagG-uneven"),
				generators(3, "tagH-uneven"),
				generators(3 * beta, "range-uneven"), publicKeys, ringAmounts, uneven,
				new SemiHonestCardinalityHidingPavu(), new IdealBatchMtA());
		assertTrue(proof.verify());
		assertEquals(6, proof.executionReport().sourcePavuInputSlots());
		assertEquals(6, proof.executionReport().targetPavuInputSlots());
	}

	@Test
	public void paillierBatchMtASharesReconstructEveryProduct() {
		PaillierBatchMtA mta = new PaillierBatchMtA(1024, 80);
		List<BigInteger> x = Arrays.asList(BigInteger.ZERO, BigInteger.valueOf(7), this.order.subtract(BigInteger.ONE));
		List<BigInteger> y = Arrays.asList(BigInteger.valueOf(5), BigInteger.valueOf(11), BigInteger.valueOf(13));
		BatchMtA.Shares shares = mta.multiply("P1", "P2", x, y, this.order);
		for (int i = 0; i < x.size(); i++) {
			assertEquals(x.get(i).multiply(y.get(i)).mod(this.order),
					shares.left().get(i).add(shares.right().get(i)).mod(this.order));
		}
		assertEquals("PAILLIER_SEMI_HONEST_STATISTICALLY_MASKED", mta.securityModel());
	}

	@Test
	public void threePartyProofAlsoVerifiesWithPaillierMtA() {
		Fixture fixture = fixture(Arrays.asList(9, 10, 11), Arrays.asList(10, 10, 10));
		MosaicCT_mp proof = fixture.prove(new PaillierBatchMtA(1024, 80));
		assertTrue(proof.verify());
		assertEquals("PAILLIER_SEMI_HONEST_STATISTICALLY_MASKED",
				proof.executionReport().mtaSecurityModel());
	}

	@Test
	public void threePartySemiHonestPavuAndMtAWorkOverRealLoopbackTcp() {
		Fixture fixture = fixture(Arrays.asList(9, 10, 11), Arrays.asList(10, 10, 10));
		try (LoopbackTcpNetwork network = new LoopbackTcpNetwork(
				Arrays.asList("P1", "P2", "P3", "COMBINER"), 0)) {
			MosaicCT_mp proof = fixture.prove(new SemiHonestCardinalityHidingPavu(network),
					new PaillierBatchMtA(1024, 80, network), network);
			assertTrue(proof.verify());
			assertTrue(network.transmittedMessages() > 0);
			assertTrue(network.transmittedBytes() > proof.proofSizeBytes());
			assertEquals("DDH_ELGAMAL_SHUFFLE_SEMI_HONEST_CARDINALITY_HIDING",
					proof.executionReport().pavuSecurityModel());
		}
	}

	private Fixture fixture(List<Integer> inputAmounts, List<Integer> outputAmounts) {
		int parties = inputAmounts.size();
		if (parties != outputAmounts.size() || parties < 3) {
			throw new IllegalArgumentException("fixture requires equal input/output party counts >= 3");
		}
		int ringSize = 8;
		int beta = 4;
		List<Integer> selected = parties == 3 ? Arrays.asList(1, 3, 6) : Arrays.asList(0, 2, 4, 6);
		List<BigInteger> secrets = IntStream.range(0, ringSize)
				.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
		List<Commitment> publicKeys = secrets.stream().map(this.commiter::mulG).collect(Collectors.toList());
		List<BigInteger> ringBlindings = IntStream.range(0, ringSize)
				.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
		List<Commitment> ringAmounts = new ArrayList<>();
		for (int i = 0; i < ringSize; i++) {
			int selectedPosition = selected.indexOf(i);
			int amount = selectedPosition >= 0 ? inputAmounts.get(selectedPosition) : i + 1;
			ringAmounts.add(this.commiter.commitToA(BigInteger.valueOf(amount), ringBlindings.get(i)));
		}
		List<MosaicParticipant> participants = new ArrayList<>();
		for (int party = 0; party < parties; party++) {
			int index = selected.get(party);
			MosaicParticipant.Source source = new MosaicParticipant.Source(index,
					secrets.get(index), ringBlindings.get(index));
			MosaicParticipant.Target target = new MosaicParticipant.Target(
					BigInteger.valueOf(outputAmounts.get(party)), this.commiter.rand());
			participants.add(new MosaicParticipant("P" + (party + 1),
					Arrays.asList(source), Arrays.asList(target)));
		}
		return new Fixture(ringSize, beta, publicKeys, ringAmounts, participants);
	}

	private VectorP generators(int size, String domain) {
		return VectorP.from(IntStream.range(0, size)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(("MosaicCT_mpTest/" + domain + "/" + i).hashCode()),
						this.curve, this.q))).collect(Collectors.toList()));
	}

	private final class Fixture {
		private final int ringSize;
		private final int beta;
		private final List<Commitment> publicKeys;
		private final List<Commitment> ringAmounts;
		private final List<MosaicParticipant> participants;

		private Fixture(int ringSize, int beta, List<Commitment> publicKeys,
				List<Commitment> ringAmounts, List<MosaicParticipant> participants) {
			this.ringSize = ringSize;
			this.beta = beta;
			this.publicKeys = publicKeys;
			this.ringAmounts = ringAmounts;
			this.participants = participants;
		}

		private MosaicCT_mp prove(BatchMtA batchMtA) {
			return prove(new IdealCardinalityHidingPavu(), batchMtA, NoOpProtocolNetwork.INSTANCE);
		}

		private MosaicCT_mp prove(PositionAwareVectorUnion pavu, BatchMtA batchMtA,
				ProtocolNetwork network) {
			int sourceCount = this.participants.stream().mapToInt(p -> p.sources().size()).sum();
			int targetCount = this.participants.stream().mapToInt(p -> p.targets().size()).sum();
			return new MosaicCT_mp(new MosaicProtocolConfig(this.beta, sourceCount, targetCount, 2, 2),
					generators(this.ringSize, "ring"), generators(sourceCount, "tagG"),
					generators(sourceCount, "tagH"),
					generators(targetCount * this.beta, "range"), this.publicKeys, this.ringAmounts,
					this.participants, pavu, batchMtA, network);
		}
	}
}
