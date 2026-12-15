import { describe, expect, it } from 'vitest';
import { parseRecoveryKey } from './recoveryKey';

const HEX64 = '030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc';

describe('parseRecoveryKey whitespace and BOM handling (Finding #14)', () => {
  it('rejects a sealing recovery key when the header line has surrounding spaces, tabs, or a non-first-line BOM', () => {
    const cases = [
      `Eight.ly Backup sealing recovery key \n\n${HEX64}\n`,
      `\t  Eight.ly Backup sealing recovery key\t\n\n${HEX64}\n`,
      `note\n\uFEFFEight.ly Backup sealing recovery key\n\n${HEX64}\n`,
    ];
    for (const input of cases) {
      expect(() => parseRecoveryKey(input)).toThrow(
        'This is a sealing recovery key, not a datastore recovery key.',
      );
    }
  });
});
