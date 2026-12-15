import { useCallback, useRef, useState } from 'react';
import { downloadRecordingArtifact } from './download';
import type { WriteErrorInfo } from './write';

export interface RecordingDownloadState {
  readonly downloadingId: string | null;
  readonly error: WriteErrorInfo | null;
  readonly errorRecordingId: string | null;
  readonly clearError: () => void;
  readonly download: (recordingId: string) => Promise<void>;
}

/** Duplicate-click prevention + short-lived error state shared by list/detail. */
export function useRecordingDownload(
  onNotFound?: (recordingId: string) => void | Promise<void>,
): RecordingDownloadState {
  const inFlightRef = useRef<Set<string>>(new Set());
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [error, setError] = useState<WriteErrorInfo | null>(null);
  const [errorRecordingId, setErrorRecordingId] = useState<string | null>(null);

  const clearError = useCallback(() => {
    setError(null);
    setErrorRecordingId(null);
  }, []);

  const download = useCallback(
    async (recordingId: string): Promise<void> => {
      if (inFlightRef.current.has(recordingId)) {
        return;
      }
      inFlightRef.current.add(recordingId);
      setDownloadingId(recordingId);
      setError(null);
      setErrorRecordingId(null);
      try {
        const outcome = await downloadRecordingArtifact(recordingId);
        if (outcome.error !== null) {
          setError(outcome.error);
          setErrorRecordingId(recordingId);
        }
        if (outcome.notFound) {
          await onNotFound?.(recordingId);
        }
      } finally {
        inFlightRef.current.delete(recordingId);
        setDownloadingId((current) => (current === recordingId ? null : current));
      }
    },
    [onNotFound],
  );

  return { downloadingId, error, errorRecordingId, clearError, download };
}
