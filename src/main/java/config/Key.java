package config;

import java.io.Serializable;
import java.math.BigInteger;

public abstract class Key<T> implements Serializable {

	/**
	 * 
	 */
	private static final long serialVersionUID = 1L;

	// generator g, h
	protected T g;
	protected T h;

	// tag proof generators
	protected T gTag;
	protected T gm, ep;

	// range proof value generators
	protected T gA, hA;

	// modulus
	protected BigInteger q;

	// order of the group
	protected BigInteger n;

	public T getGA() {
		return gA;
	}

	public T getGTag() {
		return gTag;
	}

	public T getGM() {return gm;}

	public T getHA() {
		return hA;
	}

	public T getG() {
		return g;
	}

	public T getH() {
		return h;
	}

	public T getEp() {return ep;}

	public BigInteger getQ() {
		return q;
	}

	public BigInteger getN() {
		return n;
	}
}
