import { describe, expect, it } from 'vitest';
import {
  getInitialOnlineState,
  getOfflineStatusInfo,
} from './offlineStatus';

describe('offlineStatus', () => {
  it('returns amber online warning when browser reports online', () => {
    const info = getOfflineStatusInfo(true);
    expect(info.isOnline).toBe(true);
    expect(info.tone).toBe('amber');
    expect(info.label).toContain('Browser Online');
    expect(info.label).not.toContain('\u2014');
    expect(info.label).not.toContain('\u2013');
  });

  it('returns emerald air-gapped status when browser reports offline', () => {
    const info = getOfflineStatusInfo(false);
    expect(info.isOnline).toBe(false);
    expect(info.tone).toBe('emerald');
    expect(info.label).toContain('Offline Mode Active');
    expect(info.label).not.toContain('\u2014');
    expect(info.label).not.toContain('\u2013');
  });

  it('safely resolves initial online state in a Node test environment', () => {
    expect(typeof getInitialOnlineState()).toBe('boolean');
  });
});
