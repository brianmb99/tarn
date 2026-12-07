/**
 * Top-level barrel for the new SDK surface (in-progress).
 *
 * Apps import from here:
 *
 *   import { TarnClient, defineSchema, TarnStorage } from '@tarn/sdk';
 *
 * Step 4 ships TarnClient + the dynamic collection namespace + lifecycle
 * namespaces. Step 6 ports the underlying JS client to TS (no public-API
 * change). Step 7 wires the build pipeline so consumers see this as the
 * entry point in package.json.
 */

export { TarnClient } from './client/index.js';
export type {
  ClientConfig,
  AnySchema,
  CollectionsOf,
  TarnClientCreateConfig,
  IUnderlyingClient,
  UnderlyingFactory,
} from './client/index.js';

export { defineSchema, TarnSchemaError } from './schema/index.js';
export type {
  Schema,
  SchemaInput,
  CollectionDef,
  FieldDef,
  CollectionRecord,
  RecordOfCollection,
} from './schema/index.js';

export { Collection, TarnCollectionError, TarnSchemaVersionError } from './collections/index.js';
export type { ITarnClient } from './collections/index.js';

export { TarnStorage } from './storage/index.js';
export type { TarnStorageAdapter } from './storage/index.js';

// Account-key primitives (Phase 3, RECOVERY_PLAN.md). `generateAccountKey`
// + `validateAccountKey` are useful to apps that want to validate user
// input before passing it back into `recoverAccount`. `AccountKeyPinningError`
// is the typed signal apps render distinctly when `tarn.accountKey.view()`
// detects a tampered or mis-bound wrap.
export {
  generateAccountKey,
  validateAccountKey,
  AccountKeyPinningError,
  TarnRateLimitError,
  TarnPasskeyOnlyError,
  TarnSharingKeysMissingError,
  TarnNotAuthenticatedError,
  TarnPartialListError,
  TarnShareLogConflictError,
  TarnEnvelopeConflictError,
} from './tarn.js';

export type {
  Connection,
  CreateInviteOpts,
  IncomingRequest,
  InvitePreview,
  InviteToken,
  IssuedInvite,
  ListIncomingOpts,
  RedeemedInvite,
  ShareLogEntry,
  ShareWithAllResult,
} from './sharing/index.js';

// Serialized-size cap on `CreateInviteOpts.recipient_metadata` — exported so
// apps can pre-validate before calling `tarn.connections.createInvite()`.
export { MAX_RECIPIENT_METADATA_BYTES } from './sharing.js';

// Agent write access (§11). Agent CLIs should import these from the
// standalone `tarn-client/agent-seal` entry point instead, which doesn't load
// the rest of the SDK.
export {
  AGENT_KEY_PREFIX,
  AGENT_INBOX_HPKE_INFO,
  MAX_AGENT_CIPHERTEXT_BYTES,
  MAX_AGENT_PLAINTEXT_BYTES,
  MAX_AGENT_ITEMS_PER_REQUEST,
  AgentKeyError,
  AgentSubmitError,
  parseAgentKey,
  encodeAgentKey,
  buildAgentItemAAD,
  generateInboxKeyPair,
  sealAgentItem,
  openAgentItem,
  submitAgentItems,
  getAgentKeyStatus,
} from './agent-seal.js';
export type {
  AgentKey,
  SealedAgentItem,
  AgentSubmitResult,
  AgentRemaining,
} from './agent-seal.js';
export type {
  CreatedAgentGrant,
  AgentGrantInfo,
  OpenedAgentItem,
  RejectedAgentItem,
  AgentItemPage,
  AgentItemRef,
} from './client/namespaces/agent-grants.js';
