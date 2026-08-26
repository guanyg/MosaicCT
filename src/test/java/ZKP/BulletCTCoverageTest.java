package ZKP;

import static org.junit.Assert.assertFalse;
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
import ringct.BulletCT;
import structure.VectorP;

/**
 * Independent rejection checks for BulletCT's membership, tag, balance, and
 * range constraints.
 */
public class BulletCTCoverageTest {

	private static final int RING_SIZE = 16;
	private static final int BETA = 8;
	private static final int SELECTED_INDEX = 3;

	private Commiter commiter;
	private ECCurve curve;
	private BigInteger q;

	@Before
	public void init() {
		CommiterConfig.getInstance().init(new BouncyKey("bn128"));
		this.commiter = CommiterConfig.getInstance().getCommiter();
		BigInteger order = CommiterConfig.getInstance().getKey().getN();
		this.q = CommiterConfig.getInstance().getKey().getQ();
		this.curve = new ECCurve.Fp(this.q, BigInteger.ZERO, BigInteger.valueOf(3), order, null);
	}

	@Test
	public void validFourPartProofVerifies() {
		assertTrue(createProof(false, false, 42, 42).verify());
	}

	@Test
	public void invalidMembershipIsRejected() {
		assertFalse(createProof(true, false, 42, 42).verify());
	}

	@Test
	public void invalidTagIsRejected() {
		assertFalse(createProof(false, true, 42, 42).verify());
	}

	@Test
	public void unbalancedTransactionIsRejected() {
		assertFalse(createProof(false, false, 42, 41).verify());
	}

	@Test
	public void amountOutsideRangeIsRejected() {
		assertFalse(createProof(false, false, 300, 300).verify());
	}

	private BulletCT createProof(boolean alterSelectedPublicKey, boolean alterTag,
			int selectedAmount, int targetAmount) {
		List<BigInteger> secretKeys = IntStream.range(0, RING_SIZE)
				.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
		List<Commitment> publicKeys = secretKeys.stream()
				.map(this.commiter::mulG).collect(Collectors.toList());
		if (alterSelectedPublicKey) {
			publicKeys.set(SELECTED_INDEX, this.commiter.mulG(this.commiter.rand()));
		}
		Commitment tag = alterTag
				? this.commiter.mulTag(this.commiter.rand())
				: this.commiter.mulTag(secretKeys.get(SELECTED_INDEX));

		List<BigInteger> ringBlindings = IntStream.range(0, RING_SIZE)
				.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
		List<Commitment> ringAmounts = new ArrayList<>();
		for (int i = 0; i < RING_SIZE; i++) {
			BigInteger amount = BigInteger.valueOf(i == SELECTED_INDEX ? selectedAmount : i + 1);
			ringAmounts.add(this.commiter.commitToA(amount, ringBlindings.get(i)));
		}
		BigInteger targetBlinding = this.commiter.rand();
		List<Commitment> targetAmounts = Arrays.asList(
				this.commiter.commitToA(BigInteger.valueOf(targetAmount), targetBlinding));

		List<BigInteger> selectionAndRangeBits = new ArrayList<>();
		for (int i = 0; i < RING_SIZE; i++) {
			selectionAndRangeBits.add(i == SELECTED_INDEX ? BigInteger.ONE : BigInteger.ZERO);
		}
		BigInteger target = BigInteger.valueOf(targetAmount);
		for (int bit = 0; bit < BETA; bit++) {
			selectionAndRangeBits.add(target.testBit(bit) ? BigInteger.ONE : BigInteger.ZERO);
		}

		int vectorSize = RING_SIZE + BETA;
		return new BulletCT(
				generators(vectorSize, "g"),
				generators(vectorSize, "h"),
				generators(1, "tag-g"),
				generators(1, "tag-h"),
				1,
				1,
				BETA,
				publicKeys,
				Arrays.asList(tag),
				ringAmounts,
				targetAmounts,
				secretKeys,
				Arrays.asList(SELECTED_INDEX),
				selectionAndRangeBits,
				Arrays.asList(ringBlindings.get(SELECTED_INDEX)),
				Arrays.asList(targetBlinding));
	}

	private VectorP generators(int size, String domain) {
		return VectorP.from(IntStream.range(0, size)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(("BulletCTCoverage/" + domain + "/" + i).hashCode()),
						this.curve, this.q)))
				.collect(Collectors.toList()));
	}
}
