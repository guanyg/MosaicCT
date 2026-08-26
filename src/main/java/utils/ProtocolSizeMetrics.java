package utils;

/**
 * Communication formulas from Table 3 of the BulletCT paper.
 *
 * <p>The paper compares 256-bit DLOG group/field elements and proportionally
 * converts RSA-group costs to DLOG-group costs. Consequently, the primary
 * cross-protocol metric is a 32-byte normalized element, not a Java object
 * serialization and not a 3072-bit RSA wire encoding. Actual compressed
 * DLOG encodings are also exposed where the transcript composition is known.
 */
public final class ProtocolSizeMetrics {

	public static final int PAPER_NORMALIZED_ELEMENT_BYTES = 32;
	public static final int RING_POINTER_BYTES = 4;
	private static final int COMPRESSED_GROUP_ELEMENT_BYTES = 33;
	private static final int SCALAR_BYTES = 32;

	private ProtocolSizeMetrics() {
	}

	public static int bulletCtCoreProofElements(int ringSize, int sourceCount, int targetCount, int beta) {
		return bulletCtCoreProofGroupElements(ringSize, sourceCount, targetCount, beta)
				+ bulletCtCoreProofScalars();
	}

	public static int bulletCtCoreProofGroupElements(
			int ringSize, int sourceCount, int targetCount, int beta) {
		return 2 * ceilLog2(beta * targetCount + ringSize + sourceCount) + 12;
	}

	public static int bulletCtCoreProofScalars() {
		return 10;
	}

	public static int bulletCtCoreProofNormalizedBytes(
			int ringSize, int sourceCount, int targetCount, int beta) {
		return bulletCtCoreProofElements(ringSize, sourceCount, targetCount, beta)
				* PAPER_NORMALIZED_ELEMENT_BYTES;
	}

	public static int bulletCtCoreProofBytes(int ringSize, int sourceCount, int targetCount, int beta) {
		return bulletCtCoreProofGroupElements(ringSize, sourceCount, targetCount, beta)
				* COMPRESSED_GROUP_ELEMENT_BYTES
				+ bulletCtCoreProofScalars() * SCALAR_BYTES;
	}

	public static int bulletCtTransactionDlogElements(int ringSize, int sourceCount, int targetCount, int beta) {
		return sourceCount + 2 * targetCount
				+ bulletCtCoreProofElements(ringSize, sourceCount, targetCount, beta)
				+ ringPointerElements(ringSize);
	}

	public static int bulletCtTransactionNormalizedBytes(
			int ringSize, int sourceCount, int targetCount, int beta) {
		return bulletCtCoreProofNormalizedBytes(ringSize, sourceCount, targetCount, beta)
				+ (sourceCount + 2 * targetCount) * PAPER_NORMALIZED_ELEMENT_BYTES
				+ ringSize * RING_POINTER_BYTES;
	}

	public static int bulletCtTransactionEncodedBytes(
			int ringSize, int sourceCount, int targetCount, int beta) {
		return bulletCtCoreProofBytes(ringSize, sourceCount, targetCount, beta)
				+ (sourceCount + 2 * targetCount) * COMPRESSED_GROUP_ELEMENT_BYTES
				+ ringSize * RING_POINTER_BYTES;
	}

	public static int zgsx23CoreDlogElements(int ringSize, int targetCount, int beta) {
		return 2 * ceilLog2(beta * targetCount + ringSize) + 11;
	}

	/**
	 * DLOG fields materialized by the original Java prototype.  This is one
	 * element larger than Table 3's DLOG subtotal because the prototype models
	 * the accumulator-related Q_hat as an EC point; Table 3 accounts for that
	 * component in its separate 14-RSA-element term.
	 */
	public static int zgsx23JavaTranscriptDlogElements(int ringSize, int targetCount, int beta) {
		return zgsx23JavaTranscriptGroupElements(ringSize, targetCount, beta)
				+ zgsx23JavaTranscriptScalars();
	}

	public static int zgsx23JavaTranscriptGroupElements(int ringSize, int targetCount, int beta) {
		return 2 * ceilLog2(beta * targetCount + ringSize) + 5;
	}

	public static int zgsx23JavaTranscriptScalars() {
		return 7;
	}

	public static int zgsx23JavaTranscriptDlogBytes(int ringSize, int targetCount, int beta) {
		return zgsx23JavaTranscriptGroupElements(ringSize, targetCount, beta)
				* COMPRESSED_GROUP_ELEMENT_BYTES
				+ zgsx23JavaTranscriptScalars() * SCALAR_BYTES;
	}

	public static int zgsx23TransactionDlogElements(int ringSize, int targetCount, int beta) {
		return ringSize + 2 * targetCount
				+ zgsx23CoreDlogElements(ringSize, targetCount, beta)
				+ ringPointerElements(ringSize);
	}

	public static int zgsx23RsaElements() {
		return 14;
	}

	public static int zgsx23CoreProofNormalizedElements(int ringSize, int targetCount, int beta) {
		return zgsx23CoreDlogElements(ringSize, targetCount, beta) + zgsx23RsaElements();
	}

	public static int zgsx23CoreProofNormalizedBytes(int ringSize, int targetCount, int beta) {
		return zgsx23CoreProofNormalizedElements(ringSize, targetCount, beta)
				* PAPER_NORMALIZED_ELEMENT_BYTES;
	}

	public static int zgsx23TransactionNormalizedElements(int ringSize, int targetCount, int beta) {
		return zgsx23TransactionDlogElements(ringSize, targetCount, beta) + zgsx23RsaElements();
	}

	public static int zgsx23TransactionNormalizedBytes(int ringSize, int targetCount, int beta) {
		return zgsx23CoreProofNormalizedBytes(ringSize, targetCount, beta)
				+ (ringSize + 2 * targetCount) * PAPER_NORMALIZED_ELEMENT_BYTES
				+ ringSize * RING_POINTER_BYTES;
	}

	public static int mosaicCtSpCompressedProofElements(int ringSize, int tagCount, int targetCount, int beta) {
		return mosaicCtSpCompressedProofGroupElements(ringSize, tagCount, targetCount, beta)
				+ mosaicCtSpCompressedProofScalars(ringSize, tagCount, targetCount, beta);
	}

	public static int mosaicCtSpCompressionRounds(int ringSize, int tagCount, int targetCount, int beta) {
		int dimension = ringSize + 2 * tagCount + targetCount * beta;
		/* Peel-and-fold: each round reduces the dimension to floor(n/2). */
		int rounds = 0;
		while (dimension > 8) {
			dimension /= 2;
			rounds++;
		}
		return rounds;
	}

	/** Number of peeled scalars under the peel-and-fold schedule. */
	public static int mosaicCtSpCompressionPeelCount(
			int ringSize, int tagCount, int targetCount, int beta) {
		int dimension = ringSize + 2 * tagCount + targetCount * beta;
		int peels = 0;
		while (dimension > 8) {
			if (dimension % 2 == 1) peels++;
			dimension /= 2;
		}
		return peels;
	}

	/** Terminal compressed-witness size under the peel-and-fold schedule. */
	public static int mosaicCtSpCompressionTerminalSize(
			int ringSize, int tagCount, int targetCount, int beta) {
		int dimension = ringSize + 2 * tagCount + targetCount * beta;
		while (dimension > 8) {
			dimension /= 2;
		}
		return dimension;
	}

	public static int mosaicCtSpCompressedProofGroupElements(
			int ringSize, int tagCount, int targetCount, int beta) {
		return 12 + 4 * mosaicCtSpCompressionRounds(ringSize, tagCount, targetCount, beta);
	}

	public static int mosaicCtSpCompressedProofScalars(
			int ringSize, int tagCount, int targetCount, int beta) {
		/* w, sK, xiBalance, sRange, rHatM, rS, plus peeled scalars and the
		 * terminal witness. */
		return 6 + mosaicCtSpCompressionPeelCount(ringSize, tagCount, targetCount, beta)
				+ mosaicCtSpCompressionTerminalSize(ringSize, tagCount, targetCount, beta);
	}

	public static int mosaicCtSpCompressedProofNormalizedBytes(
			int ringSize, int tagCount, int targetCount, int beta) {
		return mosaicCtSpCompressedProofElements(ringSize, tagCount, targetCount, beta)
				* PAPER_NORMALIZED_ELEMENT_BYTES;
	}

	public static int mosaicCtSpTransactionElements(int ringSize, int tagCount, int targetCount, int beta) {
		return mosaicCtSpCompressedProofElements(ringSize, tagCount, targetCount, beta)
				+ tagCount + 2 * targetCount + ringPointerElements(ringSize);
	}

	public static int mosaicCtSpTransactionNormalizedBytes(
			int ringSize, int tagCount, int targetCount, int beta) {
		return mosaicCtSpCompressedProofNormalizedBytes(ringSize, tagCount, targetCount, beta)
				+ (tagCount + 2 * targetCount) * PAPER_NORMALIZED_ELEMENT_BYTES
				+ ringSize * RING_POINTER_BYTES;
	}

	public static int mosaicCtSpTransactionEncodedBytes(
			int ringSize, int tagCount, int targetCount, int beta) {
		return mosaicCtSpCompressedProofBytes(ringSize, tagCount, targetCount, beta)
				+ (tagCount + 2 * targetCount) * COMPRESSED_GROUP_ELEMENT_BYTES
				+ ringSize * RING_POINTER_BYTES;
	}

	public static int mosaicCtSpCompressedProofBytes(int ringSize, int tagCount, int targetCount, int beta) {
		return mosaicCtSpCompressedProofGroupElements(ringSize, tagCount, targetCount, beta)
				* COMPRESSED_GROUP_ELEMENT_BYTES
				+ mosaicCtSpCompressedProofScalars(ringSize, tagCount, targetCount, beta)
				* SCALAR_BYTES;
	}

	private static int ringPointerElements(int ringSize) {
		return (ringSize + 7) / 8;
	}

	private static int ceilLog2(int value) {
		if (value <= 0) {
			throw new IllegalArgumentException("value must be positive");
		}
		return 32 - Integer.numberOfLeadingZeros(value - 1);
	}

	private static int nextPowerOfTwo(int value) {
		return 1 << ceilLog2(value);
	}
}
