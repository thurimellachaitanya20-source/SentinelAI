export const DEFAULT_PAGE_SIZE = 50;

export interface PaginationState {
  currentPage: number;
  totalPages: number;
  hasPrevious: boolean;
  hasNext: boolean;
  previousOffset: number;
  nextOffset: number;
  rangeLabel: string;
}

export function getPaginationState(
  offset: number,
  limit: number,
  total: number,
  itemCount: number
): PaginationState {
  const safeLimit = Math.max(1, limit);
  const safeOffset = Math.max(0, offset);
  const safeTotal = Math.max(0, total);

  const totalPages = safeTotal === 0 ? 1 : Math.ceil(safeTotal / safeLimit);
  const currentPage = safeTotal === 0 ? 1 : Math.min(totalPages, Math.floor(safeOffset / safeLimit) + 1);
  const hasPrevious = safeOffset > 0;
  const hasNext = safeOffset + safeLimit < safeTotal;
  const previousOffset = Math.max(0, safeOffset - safeLimit);
  const nextOffset = hasNext ? safeOffset + safeLimit : safeOffset;

  let rangeLabel = "0 of 0";
  if (safeTotal > 0 && itemCount > 0) {
    const start = safeOffset + 1;
    const end = Math.min(safeTotal, safeOffset + itemCount);
    rangeLabel = `${start}-${end} of ${safeTotal}`;
  } else if (safeTotal > 0 && itemCount === 0) {
    rangeLabel = `0 of ${safeTotal}`;
  }

  return {
    currentPage,
    totalPages,
    hasPrevious,
    hasNext,
    previousOffset,
    nextOffset,
    rangeLabel,
  };
}
