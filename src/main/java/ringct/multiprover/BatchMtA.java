package ringct.multiprover;

import java.math.BigInteger;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Multiplication-to-additive-sharing boundary used by MosaicCT_mp.
 *
 * <p>For every coordinate, the two returned shares add to {@code x[i] * y[i]}
 * in the supplied field. Implementations may use Paillier, OT, or an ideal
 * functionality for tests.
 */
public interface BatchMtA {

	Shares multiply(String leftPartyId, String rightPartyId, List<BigInteger> x,
			List<BigInteger> y, BigInteger fieldModulus);

	String securityModel();

	final class Shares implements Serializable {
		private static final long serialVersionUID = 1L;
		private final List<BigInteger> left;
		private final List<BigInteger> right;

		public Shares(List<BigInteger> left, List<BigInteger> right) {
			this.left = Collections.unmodifiableList(new ArrayList<>(left));
			this.right = Collections.unmodifiableList(new ArrayList<>(right));
			if (this.left.size() != this.right.size()) {
				throw new IllegalArgumentException("MtA share vectors must have equal size");
			}
		}

		public List<BigInteger> left() {
			return this.left;
		}

		public List<BigInteger> right() {
			return this.right;
		}
	}
}
