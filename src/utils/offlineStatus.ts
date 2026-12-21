export interface OfflineStatusInfo {
  readonly isOnline: boolean;
  readonly label: string;
  readonly tone: 'amber' | 'emerald';
}

export function getInitialOnlineState(): boolean {
  if (typeof navigator === 'undefined' || typeof navigator.onLine !== 'boolean') {
    return true;
  }
  return navigator.onLine;
}

export function getOfflineStatusInfo(isOnline: boolean): OfflineStatusInfo {
  if (isOnline) {
    return {
      isOnline: true,
      label: 'Browser Online: disconnect Wi-Fi before inspecting real exports',
      tone: 'amber',
    };
  }
  return {
    isOnline: false,
    label: 'Offline Mode Active: air-gapped in memory',
    tone: 'emerald',
  };
}
