// Evaluate representative requests against an enforce-mode policy. Same as `web-sentinel simulate`.
import { simulate, formatRows } from '../src/simulate.mjs';

console.log(formatRows(await simulate()));
