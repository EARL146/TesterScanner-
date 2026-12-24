import fs from 'node:fs/promises';
import sharp from 'sharp';

export async function prepareImages() {
  const output = 'src/generated-images';
  await fs.mkdir(output, { recursive: true });
  const manifest = {};
  let before = 0;
  let after = 0;
  for (const name of await fs.readdir('public/assets')) {
    if (!/\.(webp|png|jpe?g)$/i.test(name)) continue;
    const input = await fs.readFile('public/assets/' + name);
    const login = name === 'testerscan-login-architecture.png';
    if ((!login && input.length < 80000) || name === 'testerscan-login-artwork.png') continue;
    const { width, pages } = await sharp(input).metadata();
    if (pages > 1) continue;
    const card = /-feature-|-step-/.test(name);
    const max = Math.min(width, card ? 800 : 1440);
    const variants = [];
    const widths = [card ? 400 : 640, max].filter(w => w <= max);
    for (const w of new Set(widths)) {
      const data = await sharp(input).resize(w).webp({ quality: login ? 64 : 78 }).toBuffer();
      if (!login && data.length >= input.length) continue;
      const file = login ? (w === max ? 'login-large.webp' : 'login-small.webp') : name + '-' + w + '.webp';
      await fs.writeFile(output + '/' + file, data);
      variants.push({ file, width: w, bytes: data.length });
    }
    if (login && max <= 640) await fs.copyFile(output + '/login-large.webp', output + '/login-small.webp');
    if (!variants.length) continue;
    const largest = variants.at(-1);
    if (largest.width < max) continue;
    manifest['/assets/' + name] = variants;
    before += input.length;
    after += largest.bytes;
    console.log(name, input.length, '->', variants.map(v => v.bytes).join(' / '));
  }
  await fs.writeFile(output + '/manifest.json', JSON.stringify(manifest));
  console.log('Illustrations (largest variants, bytes):', before, '->', after);
}
