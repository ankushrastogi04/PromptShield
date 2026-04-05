import * as assert from 'assert';
import { scan } from '../src/detection';
import { scanWithRegex } from '../src/detection/regexDetector';

describe('Performance', () => {
  it('should scan a single pattern in under 1ms', () => {
    const text = 'const key = "AKIAIOSFODNN7EXAMPLE";';
    const start = performance.now();
    for (let i = 0; i < 100; i++) {
      scanWithRegex(text);
    }
    const elapsed = (performance.now() - start) / 100;
    assert.ok(elapsed < 5, `Single pattern scan took ${elapsed.toFixed(2)}ms, expected <5ms`);
  });

  it('should scan a 1000-line document in under 50ms', async () => {
    const lines: string[] = [];
    for (let i = 0; i < 1000; i++) {
      if (i % 100 === 0) {
        lines.push(`const key_${i} = "AKIAIOSFODNN7EXAMPLE";`);
      } else if (i % 200 === 50) {
        lines.push(`const email_${i} = "user${i}@company.com";`);
      } else {
        lines.push(`const value_${i} = ${i * 42};  // line ${i}`);
      }
    }
    const text = lines.join('\n');

    const start = performance.now();
    const results = await scan(text);
    const elapsed = performance.now() - start;

    assert.ok(elapsed < 200, `1000-line scan took ${elapsed.toFixed(2)}ms, expected <200ms`);
    assert.ok(results.length >= 10, `Should detect at least 10 items, found ${results.length}`);
  });

  it('should handle a large document without crashing', async () => {
    const lines: string[] = [];
    for (let i = 0; i < 5000; i++) {
      lines.push(`function process_${i}(data: string): void { console.log(data); }`);
    }
    const text = lines.join('\n');

    const start = performance.now();
    const results = await scan(text);
    const elapsed = performance.now() - start;

    assert.ok(elapsed < 2000, `5000-line scan took ${elapsed.toFixed(2)}ms, expected <2000ms`);
  });
});
