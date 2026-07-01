import { nodeFileTrace } from '@vercel/nft';
const base = process.argv[2];
console.error('[*] running nodeFileTrace (STATIC) over attacker project...');
const res = await nodeFileTrace([base + '/app/target.js'], { base });
console.error('[*] trace done. fileList size:', res.fileList.size);
