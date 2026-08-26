package ringct.multiprover;

import java.util.List;
import java.util.Map;

/** Replaceable PAVU index functionality from MP_RingCT Sections 6.1 and 7.2. */
public interface PositionAwareVectorUnion {

	<T> Layout<T> align(List<String> participantOrder, Map<String, List<T>> localRecords,
			int publicTotalRecords, int publicCapacityPerParticipant);

	String securityModel();

	interface Layout<T> {
		List<T> orderedRecords();

		List<Integer> positionsFor(String participantId);

		int publicCapacityPerParticipant();

		int fixedInputSlots();
	}
}
