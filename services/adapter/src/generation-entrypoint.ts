// This Worker must have its own isolated namespace and provider credential.
// Export only the protected class: no legacy bridge receives this Worker's env.
export { GenerationPasswordBridge } from './index';
export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };
