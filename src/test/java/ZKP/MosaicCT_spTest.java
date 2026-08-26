package ZKP;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
import java.lang.reflect.Field;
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
import ringct.MosaicCT_sp;
import structure.VectorP;

public class MosaicCT_spTest {

	private Commiter commiter;
	private ECCurve curve;
	private BigInteger q;

	@Before
	public void init() {
		CommiterConfig.getInstance().init(new BouncyKey("bn128"));
		this.commiter = CommiterConfig.getInstance().getCommiter();
		BigInteger n = CommiterConfig.getInstance().getKey().getN();
		this.q = CommiterConfig.getInstance().getKey().getQ();
		this.curve = new ECCurve.Fp(this.q, BigInteger.ZERO, BigInteger.valueOf(3), n, null);
	}

	@Test
	public void validCompressedFourPartProofVerifies() {
		MosaicCT_sp proof = createProof(42, 42, 8);
		assertTrue(proof.verify());
		assertEquals(26, proof.responseDimension());
		assertEquals(26, proof.compressionDimension());
		assertEquals(0, proof.compressionPaddingSize());
		assertEquals(33, proof.proofElementCount());
		assertEquals(38, proof.transactionElementCount());
		assertEquals(1076, proof.proofSizeBytes());
	}

	@Test
	public void unbalancedTransactionIsRejected() {
		assertFalse(createProof(42, 41, 8).verify());
	}

	@Test
	public void invalidMembershipWitnessIsRejected() {
		assertFalse(createProof(42, 42, 8, true, false).verify());
	}

	@Test
	public void invalidTagWitnessIsRejected() {
		assertFalse(createProof(42, 42, 8, false, true).verify());
	}

	@Test
	public void amountOutsideRangeIsRejected() {
		assertFalse(createProof(300, 300, 8).verify());
	}

	@Test
	@SuppressWarnings("unchecked")
	public void compressedTranscriptTamperingIsRejected() throws Exception {
		MosaicCT_sp proof = createProof(42, 42, 8);
		Field field = MosaicCT_sp.class.getDeclaredField("compressionA");
		field.setAccessible(true);
		List<Commitment> rounds = (List<Commitment>) field.get(proof);
		rounds.set(0, rounds.get(0).add(this.commiter.getG()));
		assertFalse(proof.verify());
	}

	@Test
	@SuppressWarnings("unchecked")
	public void membershipStatementTamperingIsRejected() throws Exception {
		MosaicCT_sp proof = createProof(42, 42, 8);
		Field field = MosaicCT_sp.class.getDeclaredField("publicKeys");
		field.setAccessible(true);
		List<Commitment> publicKeys = (List<Commitment>) field.get(proof);
		publicKeys.set(3, this.commiter.mulG(this.commiter.rand()));
		assertFalse(proof.verify());
	}

	@Test
	@SuppressWarnings("unchecked")
	public void tagStatementTamperingIsRejected() throws Exception {
		MosaicCT_sp proof = createProof(42, 42, 8);
		Field field = MosaicCT_sp.class.getDeclaredField("tags");
		field.setAccessible(true);
		List<Commitment> tags = (List<Commitment>) field.get(proof);
		tags.set(0, this.commiter.mulTag(this.commiter.rand()));
		assertFalse(proof.verify());
	}

	private MosaicCT_sp createProof(int selectedAmount, int targetAmount, int beta) {
		return createProof(selectedAmount, targetAmount, beta, false, false);
	}

	private MosaicCT_sp createProof(int selectedAmount, int targetAmount, int beta,
			boolean alterSelectedPublicKey, boolean alterTag) {
		int ringSize = 16;
		int selectedIndex = 3;
		List<BigInteger> secretKeys = IntStream.range(0, ringSize)
				.mapToObj(i -> this.commiter.rand())
				.collect(Collectors.toList());
		List<Commitment> publicKeys = secretKeys.stream().map(this.commiter::mulG).collect(Collectors.toList());
		if (alterSelectedPublicKey) {
			publicKeys.set(selectedIndex, this.commiter.mulG(this.commiter.rand()));
		}
		List<Integer> selectedIndices = Arrays.asList(selectedIndex);
		List<Commitment> tags = Arrays.asList(alterTag
				? this.commiter.mulTag(this.commiter.rand())
				: this.commiter.mulTag(secretKeys.get(selectedIndex)));

		List<BigInteger> ringBlindings = IntStream.range(0, ringSize)
				.mapToObj(i -> this.commiter.rand())
				.collect(Collectors.toList());
		List<Commitment> ringAmounts = new ArrayList<>();
		for (int i = 0; i < ringSize; i++) {
			BigInteger amount = BigInteger.valueOf(i == selectedIndex ? selectedAmount : i + 1);
			ringAmounts.add(this.commiter.commitToA(amount, ringBlindings.get(i)));
		}
		BigInteger targetBlinding = this.commiter.rand();
		List<Commitment> targetAmounts = Arrays.asList(
				this.commiter.commitToA(BigInteger.valueOf(targetAmount), targetBlinding));

		return new MosaicCT_sp(
				generators(ringSize, "ring"),
				generators(1, "tag-g"),
				generators(1, "tag-h"),
				generators(beta, "range"),
				publicKeys,
				tags,
				ringAmounts,
				targetAmounts,
				secretKeys,
				selectedIndices,
				Arrays.asList(BigInteger.valueOf(targetAmount)),
				Arrays.asList(ringBlindings.get(selectedIndex)),
				Arrays.asList(targetBlinding),
				beta);
	}

	private VectorP generators(int size, String domain) {
		return VectorP.from(IntStream.range(0, size)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(("MosaicCT_sp/" + domain + "/" + i).hashCode()), this.curve, this.q)))
				.collect(Collectors.toList()));
	}

}
