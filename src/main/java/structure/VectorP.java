package structure;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.List;
import java.util.stream.Collectors;

import org.bouncycastle.math.ec.ECAlgorithms;
import org.bouncycastle.math.ec.ECPoint;

import com.google.common.collect.Streams;

import commitment.BouncyCommitment;
import commitment.Commiter;
import commitment.Commitment;
import config.CommiterConfig;
import utils.MsmConfig;

public class VectorP {

	private final List<Commitment> list;

	private final Commiter commiter = CommiterConfig.getInstance().getCommiter();

	private VectorP(List<Commitment> list) {
		this.list = list;
	}

	public static VectorP from(List<Commitment> list) {
		return new VectorP(list);
	}

	public VectorP subVector(int start, int end) {
		return new VectorP(this.list.subList(start, end));
	}

	public Commitment mulBAndSum(BigInteger b) {
		return this.list.stream().reduce(this.commiter.getIdentity(), (p1, p2) -> p1.add(p2)).mul(b);
	}

	public VectorP addConstant(Commitment constant) {
		return VectorP.from(this.list.stream().map(p -> p.add(constant)).collect(Collectors.toList()));
	}

	public VectorP mulB(BigInteger b) {
		return VectorP.from(this.list.stream().map(p -> p.mul(b)).collect(Collectors.toList()));
	}

	public VectorP inverse() {
		return VectorP.from(this.list.stream().map(p -> p.mul(BigInteger.ONE.negate())).collect(Collectors.toList()));
	}

	public VectorP mulB(VectorB v) {

		int size = v.getList().size();
		List<Commitment> generators;
		if (this.list.size() > size) {
			generators = this.list.subList(0, size);
		} else {
			generators = this.list;
		}

		return new VectorP(Streams.zip(generators.stream(), v.getList().stream(), (p, b) -> p.mul(b))
				.collect(Collectors.toList()));
	}

	public VectorP padZeros(int p) {
		while (this.list.size() < p) {
			this.list.add(this.commiter.getIdentity());
		}

		return new VectorP(this.list);
	}

	public Commitment mulBAndSum(VectorB v) {
		int size = v.getList().size();
		List<Commitment> generators;
		if (this.list.size() > size) {
			generators = this.list.subList(0, size);
		} else {
			generators = this.list;
		}

		if (MsmConfig.isEnabled()) {
			return simultaneousMultiply(generators, v.getList());
		}

		return Streams.zip(generators.stream(), v.getList().stream(), (p, b) -> p.mul(b))
				.reduce(this.commiter.getIdentity(), (p1, p2) -> p1.add(p2));
	}

	/**
	 * The same value as the fold above, computed as one simultaneous
	 * multi-exponentiation (BouncyCastle interleaved wNAF) rather than one
	 * {@code multiply} per term. Enabled only via {@link MsmConfig}.
	 *
	 * <p>Terms that cannot contribute are dropped first: a zero scalar, and a
	 * point at infinity — which the padded compression vectors are full of, since
	 * {@link #padZeros(int)} pads with the identity. Both are mathematical no-ops,
	 * and {@code sumOfMultiplies} rejects an empty input, so dropping them also
	 * keeps the degenerate all-zero case well defined.
	 *
	 * <p>One caveat when reading timings from this path. {@code sumOfMultiplies}
	 * takes the curve of the first point and calls {@code importPoint} on the
	 * rest; two {@code ECCurve.Fp} instances with the same field and a/b compare
	 * equal, so mixing them is accepted, but every point that is not already on
	 * the first one's instance gets normalized — a field inversion each. Vectors
	 * here are homogeneous in practice (a vector built by {@code addP} inherits
	 * the left operand's curve throughout), and where they are not, the effect is
	 * to make this path look worse than it is, never better.
	 */
	private Commitment simultaneousMultiply(List<Commitment> generators, List<BigInteger> scalars) {
		int size = Math.min(generators.size(), scalars.size());

		ECPoint[] points = new ECPoint[size];
		BigInteger[] coefficients = new BigInteger[size];
		int used = 0;
		for (int i = 0; i < size; i++) {
			BigInteger scalar = scalars.get(i);
			if (scalar.signum() == 0) {
				continue;
			}
			ECPoint point = generators.get(i).getValue();
			if (point.isInfinity()) {
				continue;
			}
			points[used] = point;
			coefficients[used] = scalar;
			used++;
		}

		if (used == 0) {
			return this.commiter.getIdentity();
		}
		if (used < size) {
			points = Arrays.copyOf(points, used);
			coefficients = Arrays.copyOf(coefficients, used);
		}

		return new BouncyCommitment(ECAlgorithms.sumOfMultiplies(points, coefficients));
	}

	public VectorP addP(VectorP v) {
		return new VectorP(
				Streams.zip(this.list.stream(), v.list.stream(), (p1, p2) -> p1.add(p2)).collect(Collectors.toList()));
	}

	public VectorP append(VectorP v) {
        List<Commitment> l = new LinkedList<>(this.list);
		l.addAll(v.list);
		return new VectorP(l);
	}

	public Commitment sum() {
		return this.list.stream().reduce(this.commiter.getIdentity(), (c1, c2) -> c1.add(c2));
	}

	public List<Commitment> getList() {
		return list;
	}

	public int size() {
		return this.list.size();
	}
}
