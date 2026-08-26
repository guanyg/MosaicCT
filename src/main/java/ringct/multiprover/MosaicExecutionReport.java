package ringct.multiprover;

import java.io.Serializable;

/** Non-secret structural metadata from a local collaborative proof run. */
public final class MosaicExecutionReport implements Serializable {
	private static final long serialVersionUID = 1L;
	private final int participantCount;
	private final int pairCount;
	private final int mtaCoordinateCount;
	private final int sourcePavuInputSlots;
	private final int targetPavuInputSlots;
	private final String mtaSecurityModel;
	private final String pavuSecurityModel;

	MosaicExecutionReport(int participantCount, int pairCount, int mtaCoordinateCount,
			int sourcePavuInputSlots, int targetPavuInputSlots,
			String mtaSecurityModel, String pavuSecurityModel) {
		this.participantCount = participantCount;
		this.pairCount = pairCount;
		this.mtaCoordinateCount = mtaCoordinateCount;
		this.sourcePavuInputSlots = sourcePavuInputSlots;
		this.targetPavuInputSlots = targetPavuInputSlots;
		this.mtaSecurityModel = mtaSecurityModel;
		this.pavuSecurityModel = pavuSecurityModel;
	}

	public int participantCount() { return this.participantCount; }
	public int pairCount() { return this.pairCount; }
	public int mtaCoordinateCount() { return this.mtaCoordinateCount; }
	public int sourcePavuInputSlots() { return this.sourcePavuInputSlots; }
	public int targetPavuInputSlots() { return this.targetPavuInputSlots; }
	public String mtaSecurityModel() { return this.mtaSecurityModel; }
	public String pavuSecurityModel() { return this.pavuSecurityModel; }
}
