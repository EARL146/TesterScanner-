import manifest from '../generated-images/manifest.json';

const urls = import.meta.glob(['../generated-images/*.webp', '!../generated-images/login-*.webp', '!../generated-images/testerscan-login-*.webp'], { eager: true, import: 'default' });
const url = variant => urls['../generated-images/' + variant.file];

export default function Artwork({ src, sizes = '(max-width: 640px) 100vw, 600px', ...props }) {
  const variants = manifest[src];
  if (!variants) return <img src={src} {...props} />;
  return (
    <img
      decoding="async"
      src={url(variants.at(-1))}
      srcSet={variants.map(v => url(v) + ' ' + v.width + 'w').join(', ')}
      sizes={sizes}
      {...props}
    />
  );
}
