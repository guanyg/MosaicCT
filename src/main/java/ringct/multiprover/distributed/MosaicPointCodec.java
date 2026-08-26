package ringct.multiprover.distributed;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.IntStream;

import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;

import commitment.BouncyCommitment;
import commitment.Commitment;
import config.BouncyKey;
import config.CommiterConfig;
import structure.VectorP;

final class MosaicPointCodec {
	private static final BigInteger ORDER = new BigInteger(
			"21888242871839275222246405745257275088548364400416034343698204186575808495617");
	private static final BigInteger FIELD = new BigInteger(
			"21888242871839275222246405745257275088696311157297823662689037894645226208583");
	private static final ECCurve CURVE = new ECCurve.Fp(FIELD, BigInteger.ZERO,
			BigInteger.valueOf(3), ORDER, null);

	private MosaicPointCodec() { }

	static byte[] encode(Commitment commitment) {
		return ((ECPoint) commitment.getValue()).getEncoded(true);
	}

	static BouncyCommitment decode(byte[] encoded) {
		if (encoded == null || encoded.length != 33) throw new IllegalArgumentException("invalid BN128 point");
		return new BouncyCommitment(CURVE.decodePoint(encoded).normalize());
	}

	static ArrayList<byte[]> encodeList(List<Commitment> points) {
		ArrayList<byte[]> result = new ArrayList<>(points.size());
		for (Commitment point : points) result.add(encode(point));
		return result;
	}

	static List<Commitment> decodeList(List<byte[]> points) {
		List<Commitment> result = new ArrayList<>(points.size());
		for (byte[] point : points) result.add(decode(point));
		return result;
	}

	static VectorP generators(int size, String domain) {
		return VectorP.from(IntStream.range(0, size).mapToObj(index ->
				new BouncyCommitment(BouncyKey.mapIntoBN128(hash(domain + "/" + index), CURVE, FIELD)))
				.collect(java.util.stream.Collectors.toList()));
	}

	static void initializeCommonParameters() {
		CommiterConfig.getInstance().init(new BouncyKey("bn128", "MosaicCT_mp/distributed/v1"));
	}

	private static BigInteger hash(String text) {
		try {
			return new BigInteger(1, MessageDigest.getInstance("SHA-256")
					.digest(text.getBytes(StandardCharsets.UTF_8)));
		} catch (NoSuchAlgorithmException exception) {
			throw new IllegalStateException(exception);
		}
	}
}
