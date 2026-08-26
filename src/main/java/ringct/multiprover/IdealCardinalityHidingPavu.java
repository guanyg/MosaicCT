package ringct.multiprover;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Local realization of the cardinality-hiding PAVU ideal functionality.
 *
 * <p>Every record receives an independent 128-bit identifier and the union is
 * sorted by that identifier. The externally visible capacity and input slot
 * count are fixed, so tests can check cardinality-independent scheduling. This
 * class is intentionally marked as an ideal local backend: a distributed
 * deployment must replace it with an MPC/MPSU adapter without changing
 * MosaicCT_mp.
 */
public final class IdealCardinalityHidingPavu implements PositionAwareVectorUnion {
	private final SecureRandom random = new SecureRandom();

	@Override
	public <T> Layout<T> align(List<String> participantOrder, Map<String, List<T>> localRecords,
			int publicTotalRecords, int publicCapacityPerParticipant) {
		if (participantOrder == null || localRecords == null || participantOrder.size() < 2
				|| publicTotalRecords <= 0 || publicCapacityPerParticipant <= 0) {
			throw new IllegalArgumentException("invalid PAVU configuration");
		}
		Set<String> uniqueParties = new HashSet<>(participantOrder);
		if (uniqueParties.size() != participantOrder.size()) {
			throw new IllegalArgumentException("participant identifiers must be unique");
		}
		List<Entry<T>> entries = new ArrayList<>();
		Map<String, List<Entry<T>>> byParty = new HashMap<>();
		Set<String> usedIdentifiers = new HashSet<>();
		for (String party : participantOrder) {
			List<T> records = localRecords.get(party);
			if (records == null || records.size() > publicCapacityPerParticipant) {
				throw new IllegalArgumentException("missing records or private count exceeds public PAVU capacity");
			}
			List<Entry<T>> localEntries = new ArrayList<>();
			for (int localIndex = 0; localIndex < records.size(); localIndex++) {
				byte[] id;
				String encodedIdentifier;
				do {
					id = new byte[16];
					this.random.nextBytes(id);
					encodedIdentifier = new java.math.BigInteger(1, id).toString(16);
				} while (!usedIdentifiers.add(encodedIdentifier));
				Entry<T> entry = new Entry<>(id, party, localIndex, records.get(localIndex));
				entries.add(entry);
				localEntries.add(entry);
			}
			byParty.put(party, localEntries);
		}
		if (entries.size() != publicTotalRecords) {
			throw new IllegalArgumentException("local PAVU counts do not add to the public total");
		}
		entries.sort(Comparator.comparing(entry -> entry.identifier, IdealCardinalityHidingPavu::compareUnsigned));
		for (int position = 0; position < entries.size(); position++) {
			entries.get(position).position = position;
		}
		List<T> ordered = new ArrayList<>(entries.size());
		for (Entry<T> entry : entries) {
			ordered.add(entry.value);
		}
		Map<String, List<Integer>> positions = new HashMap<>();
		for (String party : participantOrder) {
			List<Entry<T>> local = byParty.get(party);
			local.sort(Comparator.comparingInt(entry -> entry.localIndex));
			List<Integer> localPositions = new ArrayList<>(local.size());
			for (Entry<T> entry : local) {
				localPositions.add(entry.position);
			}
			positions.put(party, Collections.unmodifiableList(localPositions));
		}
		return new Result<>(ordered, positions, publicCapacityPerParticipant,
				participantOrder.size() * publicCapacityPerParticipant);
	}

	@Override
	public String securityModel() {
		return "IDEAL_CARDINALITY_HIDING_FUNCTIONALITY_LOCAL_ONLY";
	}

	private static int compareUnsigned(byte[] left, byte[] right) {
		for (int i = 0; i < Math.min(left.length, right.length); i++) {
			int comparison = Integer.compare(left[i] & 0xff, right[i] & 0xff);
			if (comparison != 0) {
				return comparison;
			}
		}
		return Integer.compare(left.length, right.length);
	}

	private static final class Entry<T> {
		private final byte[] identifier;
		private final String party;
		private final int localIndex;
		private final T value;
		private int position;

		private Entry(byte[] identifier, String party, int localIndex, T value) {
			this.identifier = identifier;
			this.party = party;
			this.localIndex = localIndex;
			this.value = value;
		}
	}

	private static final class Result<T> implements Layout<T> {
		private final List<T> ordered;
		private final Map<String, List<Integer>> positions;
		private final int capacity;
		private final int fixedInputSlots;

		private Result(List<T> ordered, Map<String, List<Integer>> positions,
				int capacity, int fixedInputSlots) {
			this.ordered = Collections.unmodifiableList(new ArrayList<>(ordered));
			this.positions = Collections.unmodifiableMap(new HashMap<>(positions));
			this.capacity = capacity;
			this.fixedInputSlots = fixedInputSlots;
		}

		@Override
		public List<T> orderedRecords() {
			return this.ordered;
		}

		@Override
		public List<Integer> positionsFor(String participantId) {
			List<Integer> result = this.positions.get(participantId);
			if (result == null) {
				throw new IllegalArgumentException("unknown participant: " + participantId);
			}
			return result;
		}

		@Override
		public int publicCapacityPerParticipant() {
			return this.capacity;
		}

		@Override
		public int fixedInputSlots() {
			return this.fixedInputSlots;
		}
	}
}
