// Orders observations behind creates received by this container process only.
// A restart or a request still in transit is outside this queue's authority.
export function createStageQueue() {
  let tail = Promise.resolve();
  return function run(operation) {
    const result = tail.then(operation);
    tail = result.then(() => undefined, () => undefined);
    return result;
  };
}
