import {readdirSync} from 'node:fs';
import {resolve} from 'node:path';
import {spec} from 'node:test/reporters';
import {fileURLToPath} from 'node:url';

const directory = fileURLToPath(new URL('../internal/app/web/static/', import.meta.url));

async function* checkFiles(events) {
  let reported = false;
  for await (const event of events) {
    if (event.type === 'test:coverage') {
      reported = true;
      const covered = new Set(event.data.summary.files.map(file => resolve(file.path)));
      const missing = readdirSync(directory).filter(name => name.endsWith('.js') && !covered.has(resolve(directory, name)));
      if (missing.length) throw new Error(`Missing production JS coverage: ${missing.join(', ')}`);
    }
    yield event;
  }
  if (!reported) throw new Error('No JavaScript coverage report received');
}

export default function report(events) {
  return spec(checkFiles(events));
}
