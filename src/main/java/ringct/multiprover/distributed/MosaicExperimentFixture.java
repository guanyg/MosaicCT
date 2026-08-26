package ringct.multiprover.distributed;

import java.io.Serializable;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Serializable benchmark inputs. Private files contain only one party's witness. */
final class MosaicExperimentFixture {
	private MosaicExperimentFixture() { }

	static final class PublicData implements Serializable {
		private static final long serialVersionUID = 1L;
		final int participantCount;
		final int ringSize;
		final int sourceCount;
		final int targetCount;
		final int beta;
		final int sourceCapacity;
		final int targetCapacity;
		final ArrayList<byte[]> publicKeys;
		final ArrayList<byte[]> ringAmounts;

		PublicData(int participantCount, int ringSize, int sourceCount, int targetCount,
				int beta, int sourceCapacity, int targetCapacity,
				ArrayList<byte[]> publicKeys, ArrayList<byte[]> ringAmounts) {
			this.participantCount = participantCount;
			this.ringSize = ringSize;
			this.sourceCount = sourceCount;
			this.targetCount = targetCount;
			this.beta = beta;
			this.sourceCapacity = sourceCapacity;
			this.targetCapacity = targetCapacity;
			this.publicKeys = publicKeys;
			this.ringAmounts = ringAmounts;
		}
	}

	static final class PrivateData implements Serializable {
		private static final long serialVersionUID = 1L;
		final String participantId;
		final List<Source> sources;
		final List<Target> targets;

		PrivateData(String participantId, List<Source> sources, List<Target> targets) {
			this.participantId = participantId;
			this.sources = Collections.unmodifiableList(new ArrayList<>(sources));
			this.targets = Collections.unmodifiableList(new ArrayList<>(targets));
		}
	}

	static final class Source implements Serializable {
		private static final long serialVersionUID = 1L;
		final int ringIndex;
		final BigInteger secretKey;
		final BigInteger amountBlinding;
		Source(int ringIndex, BigInteger secretKey, BigInteger amountBlinding) {
			this.ringIndex = ringIndex;
			this.secretKey = secretKey;
			this.amountBlinding = amountBlinding;
		}
	}

	static final class Target implements Serializable {
		private static final long serialVersionUID = 1L;
		final BigInteger amount;
		final BigInteger amountBlinding;
		Target(BigInteger amount, BigInteger amountBlinding) {
			this.amount = amount;
			this.amountBlinding = amountBlinding;
		}
	}
}
