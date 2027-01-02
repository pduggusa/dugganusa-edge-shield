// The Windows note (2.50.0) was taken down in 2.50.1 at Patrick's word, January 2, 2027. Every visitor gets the page.
import fs from 'node:fs';
const src = fs.readFileSync(new URL('./src/worker.js', import.meta.url), 'utf8');
const gone = !/dg-win|visiting from Windows|WINDOWS_NOTICE/.test(src), footer = /element\.append\(TRUST_FOOTER_HTML/.test(src);
console.log((gone ? 'PASS  ' : 'FAIL  ') + 'no Windows note'); console.log((footer ? 'PASS  ' : 'FAIL  ') + 'the footer is still added');
process.exit(gone && footer ? 0 : 1);
