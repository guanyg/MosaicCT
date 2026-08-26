package commitment;

import java.math.BigInteger;

import config.CommiterConfig;
import utils.CryptoGenerator;

public interface Commiter {

	public abstract Commitment commitTo(BigInteger x);

	public abstract Commitment commitTo(BigInteger x, BigInteger r);

	public abstract Commitment commitToT(BigInteger x, BigInteger r);

	public abstract Commitment commitToA(BigInteger x, BigInteger r);

	public abstract Commitment mulG(BigInteger x);

	public abstract Commitment mulTag(BigInteger x);

	public abstract Commitment mulEp(BigInteger x);

	public abstract Commitment mulH(BigInteger x);

	public abstract Commitment mulHA(BigInteger x);

	public abstract Commitment mulGA(BigInteger x);
	
	public abstract Commitment getG();
	
	public abstract Commitment getH();

	public abstract Commitment getEp();
	
	public abstract Commitment getIdentity();

	public default BigInteger rand() {
		return CryptoGenerator.getRandomModQ(CommiterConfig.getInstance().getKey().getN());
	}
	
	public default BigInteger randBy(BigInteger q) {
		return CryptoGenerator.getRandomModQ(q);
	}
	
	public default BigInteger randWithBits(int nbits) {
		return CryptoGenerator.getRandomWithBits(nbits);
	}
}
