// an EventSource plus the one fallback rule: on error, push is over and the polling loop takes over
export function openQueueStream(
  url: string,
  onPayload: (data: string) => void,
  onError: () => void,
): () => void {
  const es = new EventSource(url);
  es.onmessage = (event) => onPayload(event.data);
  es.onerror = () => { es.close(); onError(); };
  return () => es.close();
}
