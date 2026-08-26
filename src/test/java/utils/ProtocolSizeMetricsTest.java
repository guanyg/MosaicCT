package utils;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

/** Verifies the 32-byte normalized communication model against Figure 2. */
public class ProtocolSizeMetricsTest {

	@Test
	public void reproducesBulletCtFigureTwoEndpoints() {
		// revised eprint protocol adds the A, D, F commitments (+3 core points)
		assertEquals(2384, ProtocolSizeMetrics.bulletCtTransactionNormalizedBytes(116, 16, 2, 64));
		assertEquals(3408, ProtocolSizeMetrics.bulletCtTransactionNormalizedBytes(116, 16, 16, 64));
	}

	@Test
	public void reproducesZgsx23FigureTwoEndpoints() {
		assertEquals(3744, ProtocolSizeMetrics.zgsx23TransactionNormalizedBytes(64, 2, 64));
		assertEquals(4832, ProtocolSizeMetrics.zgsx23TransactionNormalizedBytes(64, 16, 64));
	}

	@Test
	public void coreProofBytesUseOneCommonNormalization() {
		assertEquals(1216, ProtocolSizeMetrics.bulletCtCoreProofNormalizedBytes(32, 2, 2, 64));
		assertEquals(1312, ProtocolSizeMetrics.zgsx23CoreProofNormalizedBytes(32, 2, 64));
		assertEquals(1408, ProtocolSizeMetrics.mosaicCtSpCompressedProofNormalizedBytes(32, 2, 2, 64));
	}

	@Test
	public void transcriptFieldCountsAndEncodingsAreSeparatedFromPaperNormalization() {
		assertEquals(24, ProtocolSizeMetrics.bulletCtCoreProofGroupElements(16, 1, 1, 16));
		assertEquals(10, ProtocolSizeMetrics.bulletCtCoreProofScalars());
		assertEquals(34, ProtocolSizeMetrics.bulletCtCoreProofElements(16, 1, 1, 16));
		assertEquals(1112, ProtocolSizeMetrics.bulletCtCoreProofBytes(16, 1, 1, 16));

		assertEquals(21, ProtocolSizeMetrics.zgsx23CoreDlogElements(16, 1, 16));
		assertEquals(22, ProtocolSizeMetrics.zgsx23JavaTranscriptDlogElements(16, 1, 16));
		assertEquals(719, ProtocolSizeMetrics.zgsx23JavaTranscriptDlogBytes(16, 1, 16));

		assertEquals(2, ProtocolSizeMetrics.mosaicCtSpCompressionRounds(16, 1, 1, 16));
		assertEquals(1, ProtocolSizeMetrics.mosaicCtSpCompressionPeelCount(16, 1, 1, 16));
		assertEquals(8, ProtocolSizeMetrics.mosaicCtSpCompressionTerminalSize(16, 1, 1, 16));
		assertEquals(20, ProtocolSizeMetrics.mosaicCtSpCompressedProofGroupElements(16, 1, 1, 16));
		assertEquals(15, ProtocolSizeMetrics.mosaicCtSpCompressedProofScalars(16, 1, 1, 16));
		assertEquals(35, ProtocolSizeMetrics.mosaicCtSpCompressedProofElements(16, 1, 1, 16));
		assertEquals(1140, ProtocolSizeMetrics.mosaicCtSpCompressedProofBytes(16, 1, 1, 16));
	}

	@Test
	public void mosaicTerminalVectorUsesAtMostEightScalars() {
		assertEquals(10, ProtocolSizeMetrics.mosaicCtSpCompressedProofScalars(1, 1, 1, 1));
		assertEquals(15, ProtocolSizeMetrics.mosaicCtSpCompressedProofScalars(16, 1, 1, 16));
	}
}
