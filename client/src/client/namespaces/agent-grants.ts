/**
 * `tarn.agentGrants.*` — agent write access management.
 *
 * Allows users to create revocable keys that external agents (e.g. CLIs)
 * can use to drop HPKE-sealed items into the user's inbox. The user's app
 * fetches them, decrypts them, and processes them.
 */

export type AgentGrantRecord = {
  grant_id: string;
  secret: string; // Only present on create
  app: string;
  created_at: number;
  expires_at: number | null;
  caps: {
    lifetime_items: number;
    daily_items: number;
    waiting_items: number;
  };
};

export type AgentInboxItem = {
  grant_id: string;
  item_id: string;
  enc: string; // Base64 HPKE encapsulated key
  ct: string;  // Base64 ciphertext
  received_at: number;
};

export interface IAgentGrantsClient {
  createAgentGrant(opts?: { expires_at?: number }): Promise<AgentGrantRecord>;
  revokeAgentGrant(grantId: string): Promise<void>;
  fetchPendingItems(grantId?: string): Promise<AgentInboxItem[]>;
  ackItems(items: Array<{ grant_id: string; item_id: string }>): Promise<number>;
}

export class AgentGrantsNamespace {
  readonly #client: IAgentGrantsClient;

  constructor(client: IAgentGrantsClient) {
    this.#client = client;
  }

  /**
   * Create a new agent grant. The returned `secret` is shown only once
   * and must be saved by the caller.
   */
  async create(opts?: { expiresAt?: number }): Promise<AgentGrantRecord> {
    const createOpts = opts?.expiresAt !== undefined
      ? { expires_at: opts.expiresAt }
      : undefined;
    return this.#client.createAgentGrant(createOpts);
  }

  /**
   * Revoke an agent grant by ID. This immediately stops new submissions
   * and deletes any waiting inbox items.
   */
  async revoke(grantId: string): Promise<void> {
    return this.#client.revokeAgentGrant(grantId);
  }

  /**
   * Fetch pending inbox items. Optionally filter by grant_id.
   */
  async fetchPending(grantId?: string): Promise<AgentInboxItem[]> {
    return this.#client.fetchPendingItems(grantId);
  }

  /**
   * Acknowledge (delete) processed inbox items.
   * Returns the count of items actually deleted.
   */
  async ack(items: Array<{ grant_id: string; item_id: string }>): Promise<number> {
    return this.#client.ackItems(items);
  }
}
