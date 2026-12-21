import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const srcRoot = join(dirname(fileURLToPath(import.meta.url)), '..');

function readSrc(relativePath: string): string {
  return readFileSync(join(srcRoot, relativePath), 'utf8');
}

describe('layout overflow wrapping for long unbroken names', () => {
  it('defines overflow-wrap: anywhere and word-break: break-word for rendered results', () => {
    const css = readSrc('index.css');
    expect(css).toContain('overflow-wrap: anywhere');
    expect(css).toContain('word-break: break-word');
    expect(css).toContain('.wrap-anywhere');
  });

  it('applies wrapping classes to Entra finding names, cells, and results', () => {
    const entraTab = readSrc('components/EntraCheckerTab.tsx');
    expect(entraTab).toContain('wrap-anywhere');
    expect(entraTab).toMatch(
      /className="wrap-anywhere min-w-0 max-w-full"[\s\S]*\{finding\.appName\}/
    );
    expect(entraTab).toMatch(
      /<h4 className="wrap-anywhere min-w-0 max-w-full[\s\S]*\{finding\.title\}/
    );
    expect(entraTab).toMatch(
      /className="wrap-anywhere mt-3 min-w-0 max-w-full[\s\S]*\{finding\.evidence\}/
    );
  });

  it('applies wrapping classes to sanitiser result textareas and the app shell', () => {
    const piiTab = readSrc('components/PiiSanitiserTab.tsx');
    const app = readSrc('App.tsx');
    expect(piiTab).toContain('wrap-anywhere');
    expect(piiTab).toContain('id="pii-sanitised-output"');
    expect(piiTab).toContain('id="pii-restored-output"');
    expect(app).toContain('wrap-anywhere');
  });
});
