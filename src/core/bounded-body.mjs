export async function readBoundedBody(request, maxBytes) {
  if (['GET', 'HEAD'].includes(request.method) || !request.body) return { oversized: false, text: '', bytes: 0 };
  const reader = request.clone().body.getReader(), decoder = new TextDecoder();
  let bytes = 0, text = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > maxBytes) { await reader.cancel(); return { oversized: true, text: '', bytes }; }
    text += decoder.decode(value, { stream: true });
  }
  text += decoder.decode();
  return { oversized: false, text, bytes };
}
