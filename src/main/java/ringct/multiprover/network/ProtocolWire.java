package ringct.multiprover.network;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.List;

import org.bouncycastle.math.ec.ECPoint;

import commitment.Commitment;

/** Canonical encoders for protocol traffic accounting and TCP transport. */
public final class ProtocolWire {
	private ProtocolWire() { }

	public static byte[] points(Commitment... points) {
		ByteArrayOutputStream output = new ByteArrayOutputStream(points.length * 33);
		for (Commitment point : points) writePoint(output, point);
		return output.toByteArray();
	}

	public static byte[] pointList(List<Commitment> points) {
		ByteArrayOutputStream output = new ByteArrayOutputStream(points.size() * 33);
		for (Commitment point : points) writePoint(output, point);
		return output.toByteArray();
	}

	public static byte[] scalars(List<BigInteger> scalars) {
		ByteArrayOutputStream output = new ByteArrayOutputStream(scalars.size() * 32);
		for (BigInteger scalar : scalars) writeFixed(output, scalar, 32);
		return output.toByteArray();
	}

	public static byte[] bigIntegers(List<BigInteger> values, int fixedBytes) {
		ByteArrayOutputStream output = new ByteArrayOutputStream(values.size() * fixedBytes);
		for (BigInteger value : values) writeFixed(output, value, fixedBytes);
		return output.toByteArray();
	}

	private static void writePoint(ByteArrayOutputStream output, Commitment commitment) {
		Object value = commitment.getValue();
		if (!(value instanceof ECPoint)) throw new IllegalArgumentException("expected ECPoint commitment");
		byte[] encoded = ((ECPoint) value).getEncoded(true);
		if (encoded.length == 1) {
			byte[] paddedIdentity = new byte[33];
			paddedIdentity[32] = encoded[0];
			encoded = paddedIdentity;
		}
		if (encoded.length != 33) throw new IllegalArgumentException("unexpected compressed point size");
		output.write(encoded, 0, encoded.length);
	}

	private static void writeFixed(ByteArrayOutputStream output, BigInteger value, int bytes) {
		byte[] source = value.signum() < 0 ? value.negate().toByteArray() : value.toByteArray();
		int sourceOffset = Math.max(0, source.length - bytes);
		int sourceLength = source.length - sourceOffset;
		byte[] encoded = new byte[bytes];
		System.arraycopy(source, sourceOffset, encoded, bytes - sourceLength, sourceLength);
		output.write(encoded, 0, encoded.length);
	}
}
