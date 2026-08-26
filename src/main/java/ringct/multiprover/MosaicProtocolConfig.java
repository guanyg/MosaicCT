package ringct.multiprover;

import java.io.Serializable;

/** Public parameters that also fix cardinality-independent PAVU scheduling. */
public final class MosaicProtocolConfig implements Serializable {
	private static final long serialVersionUID = 1L;
	private final int beta;
	private final int sourceCount;
	private final int targetCount;
	private final int sourceCapacityPerParticipant;
	private final int targetCapacityPerParticipant;

	public MosaicProtocolConfig(int beta, int sourceCount, int targetCount,
			int sourceCapacityPerParticipant, int targetCapacityPerParticipant) {
		if (beta <= 0 || sourceCount <= 0 || targetCount <= 0
				|| sourceCapacityPerParticipant <= 0 || targetCapacityPerParticipant <= 0) {
			throw new IllegalArgumentException("MosaicCT_mp public counts and capacities must be positive");
		}
		this.beta = beta;
		this.sourceCount = sourceCount;
		this.targetCount = targetCount;
		this.sourceCapacityPerParticipant = sourceCapacityPerParticipant;
		this.targetCapacityPerParticipant = targetCapacityPerParticipant;
	}

	public int beta() {
		return this.beta;
	}

	public int sourceCount() {
		return this.sourceCount;
	}

	public int targetCount() {
		return this.targetCount;
	}

	public int sourceCapacityPerParticipant() {
		return this.sourceCapacityPerParticipant;
	}

	public int targetCapacityPerParticipant() {
		return this.targetCapacityPerParticipant;
	}
}
