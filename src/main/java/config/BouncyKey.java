package config;

import java.math.BigInteger;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;

import utils.CryptoGenerator;

public class BouncyKey extends Key<ECPoint> {

	/**
	 * 
	 */
	private static final long serialVersionUID = 1L;

	public BouncyKey(String keyName) {
		this(keyName, null);
	}

	/**
	 * Builds a key with deterministic domain-separated BN128 generators when a
	 * domain is supplied. Distributed provers must use this constructor so every
	 * JVM derives exactly the same public parameters.
	 */
	public BouncyKey(String keyName, String deterministicDomain) {
		switch (keyName) {
		case "secp256k1":
		case "secp384r1":
		case "secp521r1":
			X9ECParameters parameters = CustomNamedCurves.getByName(keyName);
			this.g = parameters.getG();
			this.n = parameters.getN();
			this.h = this.g.multiply(CryptoGenerator.getRandomModQ(this.n));
			break;
		case "bn128":
			this.n = new BigInteger("21888242871839275222246405745257275088548364400416034343698204186575808495617");
			this.q = new BigInteger("21888242871839275222246405745257275088696311157297823662689037894645226208583");
			ECCurve curve = new ECCurve.Fp(this.q, BigInteger.ZERO, BigInteger.valueOf(3), this.n, null);

			if (deterministicDomain == null) {
				this.g = randomBn128Generator(curve);
				this.h = randomBn128Generator(curve);
				this.gA = randomBn128Generator(curve);
				this.hA = randomBn128Generator(curve);
				this.gTag = randomBn128Generator(curve);
				this.gm = randomBn128Generator(curve);
				this.ep = randomBn128Generator(curve);
			} else {
				this.g = deterministicBn128Generator(deterministicDomain, "g", curve);
				this.h = deterministicBn128Generator(deterministicDomain, "h", curve);
				this.gA = deterministicBn128Generator(deterministicDomain, "gA", curve);
				this.hA = deterministicBn128Generator(deterministicDomain, "hA", curve);
				this.gTag = deterministicBn128Generator(deterministicDomain, "gTag", curve);
				this.gm = deterministicBn128Generator(deterministicDomain, "gm", curve);
				this.ep = deterministicBn128Generator(deterministicDomain, "ep", curve);
			}

			break;
		}
	}

	private ECPoint randomBn128Generator(ECCurve curve) {
		return mapIntoBN128(BigInteger.valueOf(
				String.valueOf(Math.random() + System.nanoTime()).hashCode()), curve, this.q);
	}

	private ECPoint deterministicBn128Generator(String domain, String label, ECCurve curve) {
		byte[] encoded = (domain + "/" + label).getBytes(java.nio.charset.StandardCharsets.UTF_8);
		return mapIntoBN128(new BigInteger(1, sha256(encoded)), curve, this.q);
	}

	private static byte[] sha256(byte[] value) {
		try {
			return java.security.MessageDigest.getInstance("SHA-256").digest(value);
		} catch (java.security.NoSuchAlgorithmException exception) {
			throw new IllegalStateException("SHA-256 is unavailable", exception);
		}
	}

	public static ECPoint mapIntoBN128(BigInteger seed, ECCurve curve, BigInteger p) {

		seed = seed.mod(p);

		BigInteger y;

		seed = seed.subtract(BigInteger.ONE);
		do {
			seed = seed.add(BigInteger.ONE);
			BigInteger ySquared = seed.pow(3).add(BigInteger.valueOf(3)).mod(p);
			y = ySquared.modPow((p.add(BigInteger.ONE)).divide(BigInteger.valueOf(4)), p);
			if (y.modPow(BigInteger.valueOf(2), p).equals(ySquared)) {
				break;
			}
		} while (true);
		return curve.validatePoint(seed, y);
	}
}
