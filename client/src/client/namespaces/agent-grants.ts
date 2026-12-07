/**
 * `tarn.agentGrants.*` — agent write access (protocol §11).
 *
 * A grant gives an external agent (CLI, MCP server) a revocable agent key
 * that can only drop HPKE-sealed items into this account's agent inbox. The
 * app fetches and opens them with the grant's inbox private key (held only
 * in the encrypted `tarn-agent-grants-v1` record), processes them, and acks.
 *
 * Agents seal and submit with the standalone `tarn-client/agent-seal` entry
 * point, which doesn't load the rest of the SDK.
 */

export type CreatedAgentGrant = {
  grant_id: string;
  /** Hand this to the agent. Shown once; Tarn stores only a hash of its secret. */
  agent_key: string;
  label: string | null;
  created_at: number;
  expires_at: number | null;
};

export type AgentGrantInfo = {
  grant_id: string;
  label: string | null;
  created_at: number;
  expires_at: number | null;
  revoked_at: number | null;
  last_used_at: number | null;
  items_used: number;
  items_today: number;
  waiting: number;
  has_local_key: boolean;
};

export type OpenedAgentItem = {
  grant_id: string;
  item_id: string;
  plaintext: Uint8Array;
  received_at: number;
  seq: number;
};

export type RejectedAgentItem = {
  grant_id: string;
  item_id: string;
  reason: 'no_local_key' | 'open_failed';
  seq: number;
};

export type AgentItemPage = {
  items: OpenedAgentItem[];
  rejected: RejectedAgentItem[];
  next_cursor: number | null;
};

export type AgentItemRef = { grant_id: string; item_id: string };

export interface IAgentGrantsClient {
  createAgentGrant(opts?: { label?: string; expiresAt?: number }): Promise<CreatedAgentGrant>;
  listAgentGrants(): Promise<AgentGrantInfo[]>;
  revokeAgentGrant(grantId: string): Promise<{ revoked: boolean; deleted_items: number }>;
  fetchPendingAgentItems(opts?: { grantId?: string; limit?: number; after?: number }): Promise<AgentItemPage>;
  ackAgentItems(items: AgentItemRef[]): Promise<number>;
}

export class AgentGrantsNamespace {
  readonly #client: IAgentGrantsClient;

  constructor(client: IAgentGrantsClient) {
    this.#client = client;
  }

  /** Create a grant and return the agent key to hand to the agent. */
  async create(opts?: { label?: string; expiresAt?: number }): Promise<CreatedAgentGrant> {
    return await this.#client.createAgentGrant(opts);
  }

  /** This account's grants for this app, with usage and local labels. */
  async list(): Promise<AgentGrantInfo[]> {
    return await this.#client.listAgentGrants();
  }

  /** Revoke a grant; its waiting items are deleted and its local key removed. */
  async revoke(grantId: string): Promise<{ revoked: boolean; deleted_items: number }> {
    return await this.#client.revokeAgentGrant(grantId);
  }

  /** Fetch and open one page of waiting items (oldest first). */
  async fetchPending(opts?: { grantId?: string; limit?: number; after?: number }): Promise<AgentItemPage> {
    return await this.#client.fetchPendingAgentItems(opts);
  }

  /** Delete processed or rejected items. Returns how many were deleted. */
  async ack(items: AgentItemRef[]): Promise<number> {
    return await this.#client.ackAgentItems(items);
  }
}
