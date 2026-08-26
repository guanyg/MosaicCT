package commitment;

import java.io.Serializable;
import java.math.BigInteger;

import config.BouncyKey;
import config.CommiterConfig;

public class BouncyCommiter implements Commiter, Serializable {

	/**
	 * 
	 */
	private static final long serialVersionUID = 1L;
	private transient final BouncyKey key = (BouncyKey) CommiterConfig.getInstance().getKey();

	public BouncyCommiter() {
	}

	@Override
	public BouncyCommitment commitTo(BigInteger x) {
		return this.commitTo(x, this.rand());
	}

	@Override
	public BouncyCommitment commitTo(BigInteger x, BigInteger r) {
		return new BouncyCommitment(this.key.getG().multiply(x).add(this.key.getH().multiply(r)));
	}

	@Override // range proof value commitments
	public BouncyCommitment commitToA(BigInteger x, BigInteger r) {
		return new BouncyCommitment(this.key.getGA().multiply(x).add(this.key.getHA().multiply(r)));
	}

	@Override // tag proof m_hat
	public BouncyCommitment commitToT(BigInteger x, BigInteger r) {
		return new BouncyCommitment(this.key.getGM().multiply(x).add(this.key.getHA().multiply(r)));
	}

	@Override
	public BouncyCommitment mulG(BigInteger x) {
		return new BouncyCommitment(this.key.getG().multiply(x));
	}

	@Override
	public BouncyCommitment mulH(BigInteger x) {
		return new BouncyCommitment(this.key.getH().multiply(x));
	}

	@Override
	public BouncyCommitment mulTag(BigInteger x) {
		return new BouncyCommitment(this.key.getGTag().multiply(x));
	}

	public BouncyCommitment mulEp(BigInteger x) {
		return new BouncyCommitment(this.key.getEp().multiply(x));
	}

	@Override
	public BouncyCommitment mulHA(BigInteger x) {
		return new BouncyCommitment(this.key.getHA().multiply(x));
	}

	@Override
	public BouncyCommitment mulGA(BigInteger x) {
		return new BouncyCommitment(this.key.getGA().multiply(x));
	}

	@Override
	public Commitment getIdentity() {
		return new BouncyCommitment(this.key.getG().multiply(BigInteger.ZERO));
	}

	@Override
	public Commitment getG() {
		return new BouncyCommitment(this.key.getG());
	}
	
	@Override
	public Commitment getH() {
		return new BouncyCommitment(this.key.getH());
	}

	@Override
	public Commitment getEp() {
		return new BouncyCommitment(this.key.getEp());
	}
}
