package ZKP;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import org.bouncycastle.math.ec.ECPoint;
import org.junit.Before;
import org.junit.Test;

import commitment.Commitment;
import commitment.Commiter;
import config.BouncyKey;
import config.CommiterConfig;
import structure.VectorB;
import structure.VectorP;
import utils.MsmConfig;

/**
 * The MSM path in {@link VectorP#mulBAndSum(VectorB)} must be a pure
 * optimization: same value as the artifact's term-by-term fold, for every input
 * shape the protocols actually produce.
 *
 * <p>Run this before trusting any number out of
 * {@link MsmPrimitiveExperimentTest}. It is the test that catches a misuse of
 * {@code ECAlgorithms.sumOfMultiplies} — wrong argument order, mishandled zero
 * scalars, or the identity points that {@link VectorP#padZeros(int)} inserts.
 */
public class VectorPMsmEquivalenceTest {

	private Commiter commiter;
	private BigInteger order;

	@Before
	public void init() {
		CommiterConfig.getInstance().init(new BouncyKey("bn128"));
		this.commiter = CommiterConfig.getInstance().getCommiter();
		this.order = CommiterConfig.getInstance().getKey().getN();
	}

	@Test
	public void msmMatchesNaiveFold() {
		for (int size : new int[] { 1, 2, 3, 8, 17, 64, 129 }) {
			VectorP points = randomPoints(size, false);
			VectorB scalars = VectorB.randoms(size, this.order);
			assertSamePoint("dense size=" + size, points, scalars);
		}
	}

	@Test
	public void msmMatchesNaiveFoldWithZeroScalars() {
		int size = 32;
		VectorP points = randomPoints(size, false);

		List<BigInteger> values = new ArrayList<>();
		for (int i = 0; i < size; i++) {
			// every third coordinate contributes nothing
			values.add(i % 3 == 0 ? BigInteger.ZERO : this.commiter.rand());
		}
		assertSamePoint("sparse", points, VectorB.from(values, this.order));
	}

	@Test
	public void msmMatchesNaiveFoldWithIdentityPadding() {
		// What the compression vectors look like: real generators followed by the
		// identity padding padZeros inserts, against scalars that are zero there.
		int real = 20;
		int padded = 32;

		VectorP points = randomPoints(real, false).padZeros(padded);

		List<BigInteger> values = new ArrayList<>();
		for (int i = 0; i < padded; i++) {
			values.add(i < real ? this.commiter.rand() : BigInteger.ZERO);
		}
		assertSamePoint("identity-padded", points, VectorB.from(values, this.order));
	}

	@Test
	public void msmMatchesNaiveFoldWhenEverythingCancels() {
		int size = 16;
		VectorP points = randomPoints(size, true);
		VectorB zeros = VectorB.zeros(size, this.order);

		ECPoint result = evaluate(points, zeros, true);
		assertTrue("all-zero scalars must give the identity", result.isInfinity());
		assertSamePoint("all-zero", points, zeros);
	}

	@Test
	public void msmRespectsTruncationToTheShorterVector() {
		// mulBAndSum truncates to the shorter of the two, and the MSM path has to
		// truncate identically or it would sum extra generators.
		VectorP points = randomPoints(48, false);
		VectorB scalars = VectorB.randoms(20, this.order);
		assertSamePoint("truncating", points, scalars);
	}

	@Test
	public void configDefaultsToTheArtifactPrimitive() {
		assertFalse(
				"MSM must be opt-in so existing measurements keep the artifact's arithmetic",
				MsmConfig.isEnabled());
	}

	private VectorP randomPoints(int size, boolean includeIdentity) {
		List<Commitment> points = new ArrayList<>();
		for (int i = 0; i < size; i++) {
			if (includeIdentity && i % 5 == 0) {
				points.add(this.commiter.getIdentity());
			} else {
				points.add(this.commiter.mulG(this.commiter.rand()));
			}
		}
		return VectorP.from(points);
	}

	private ECPoint evaluate(VectorP points, VectorB scalars, boolean msm) {
		boolean previous = MsmConfig.setEnabled(msm);
		try {
			Commitment result = points.mulBAndSum(scalars);
			return result.getValue();
		} finally {
			MsmConfig.setEnabled(previous);
		}
	}

	private void assertSamePoint(String label, VectorP points, VectorB scalars) {
		ECPoint naive = evaluate(points, scalars, false);
		ECPoint fast = evaluate(points, scalars, true);
		assertTrue(
				label + ": MSM result must equal the term-by-term fold",
				naive.equals(fast));
	}
}

