import { describe, expect, it } from 'vitest';
import { PasswordIdempotencyKey } from './password';

describe('PasswordIdempotencyKey', () => {
  it('reuses one key for identical form values', async () => {
    const manager = new PasswordIdempotencyKey();
    const first = await manager.keyFor('current', 'new-password-123', 'token');
    const second = await manager.keyFor('current', 'new-password-123', 'token');
    expect(first).toHaveLength(36);
    expect(second).toBe(first);
  });

  it('starts a new key when any form value changes', async () => {
    const manager = new PasswordIdempotencyKey();
    const first = await manager.keyFor('current', 'new-password-123', 'token');
    const second = await manager.keyFor('current', 'new-password-456', 'token');
    expect(second).not.toBe(first);
    expect(await manager.keyFor('current', 'new-password-456', 'token')).toBe(
      second,
    );
  });

  it('generates a different key after the previous one is discarded', async () => {
    const manager = new PasswordIdempotencyKey();
    const first = await manager.keyFor('current', 'new-password-123', 'token');
    manager.discard();
    const second = await manager.keyFor('current', 'new-password-123', 'token');
    expect(second).not.toBe(first);
    expect(manager.peek()).toBe(second);
  });
});
