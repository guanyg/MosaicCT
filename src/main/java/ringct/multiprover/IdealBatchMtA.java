package ringct.multiprover;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/** Fast ideal-functionality backend for protocol and algebra tests. */
public final class IdealBatchMtA implements BatchMtA {
	private final SecureRandom random;

	public IdealBatchMtA() {
		this(new SecureRandom());
	}

	IdealBatchMtA(SecureRandom random) {
		this.random = random;
	}

	@Override
	public Shares multiply(String leftPartyId, String rightPartyId, List<BigInteger> x,
			List<BigInteger> y, BigInteger fieldModulus) {
		validate(x, y, fieldModulus);
		List<BigInteger> left = new ArrayList<>(x.size());
		List<BigInteger> right = new ArrayList<>(x.size());
		for (int i = 0; i < x.size(); i++) {
			BigInteger mask = randomFieldElement(fieldModulus);
			BigInteger product = x.get(i).multiply(y.get(i)).mod(fieldModulus);
			left.add(mask);
			right.add(product.subtract(mask).mod(fieldModulus));
		}
		return new Shares(left, right);
	}

	@Override
	public String securityModel() {
		return "IDEAL_FUNCTIONALITY_FOR_LOCAL_TESTS";
	}

	private BigInteger randomFieldElement(BigInteger modulus) {
		BigInteger value;
		do {
			value = new BigInteger(modulus.bitLength(), this.random);
		} while (value.compareTo(modulus) >= 0);
		return value;
	}

	static void validate(List<BigInteger> x, List<BigInteger> y, BigInteger modulus) {
		if (x == null || y == null || modulus == null || modulus.signum() <= 0
				|| x.size() != y.size()) {
			throw new IllegalArgumentException("invalid BatchMtA inputs");
		}
	}
}
