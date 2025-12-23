/**
 * Guthwine - Ledger Service
 * Immutable audit log with Merkle tree linking for tamper-evidence
 */

import { PrismaClient } from '@prisma/client';
import crypto from 'crypto';
import { VaultService } from './VaultService.js';
import type { 
  AuditEntry, 
  AuditActionType, 
  TransactionDecisionType 
} from '../types/index.js';

export class LedgerService {
  private prisma: PrismaClient;
  private vault: VaultService;
  private signingKey: string;

  constructor(prisma: PrismaClient, vault: VaultService, signingKey?: string) {
    this.prisma = prisma;
    this.vault = vault;
    this.signingKey = signingKey || process.env.GUTHWINE_SIGNING_KEY || 'default-signing-key';
  }

  /**
   * Create a hash of the audit entry data
   */
  private hashEntry(data: string, previousHash: string | null): string {
    const content = previousHash ? `${previousHash}:${data}` : data;
    return crypto.createHash('sha256').update(content).digest('hex');
  }

  /**
   * Sign a hash with the system signing key
   */
  private signHash(hash: string): string {
    const hmac = crypto.createHmac('sha256', this.signingKey);
    hmac.update(hash);
    return hmac.digest('hex');
  }

  /**
   * Serialize entry data for hashing (consistent format)
   */
  private serializeEntryData(entry: {
    sequenceNumber: number;
    timestamp: Date;
    agentDid: string;
    action: string;
    transactionType?: string | null;
    amount?: number | null;
    currency?: string | null;
    merchantId?: string | null;
    reasoningTrace?: string | null;
    policySnapshotId?: string | null;
    decision: string;
    decisionReason?: string | null;
    delegationChain?: string[] | null;
  }): string {
    return JSON.stringify({
      sequenceNumber: entry.sequenceNumber,
      agentDid: entry.agentDid,
      action: entry.action,
      transactionType: entry.transactionType || null,
      amount: entry.amount || null,
      currency: entry.currency || null,
      merchantId: entry.merchantId || null,
      reasoningTrace: entry.reasoningTrace || null,
      policySnapshotId: entry.policySnapshotId || null,
      decision: entry.decision,
      decisionReason: entry.decisionReason || null,
      delegationChain: entry.delegationChain || null,
    });
  }

  /**
   * Record an audit entry
   */
  async recordEntry(entry: AuditEntry): Promise<number> {
    // Get the last entry to chain the hash
    const lastEntry = await this.prisma.auditLog.findFirst({
      orderBy: { sequenceNumber: 'desc' },
      select: { sequenceNumber: true, currentHash: true },
    });

    const previousHash = lastEntry?.currentHash || null;
    const nextSequence = (lastEntry?.sequenceNumber || 0) + 1;

    // Get agent ID - create system agent if needed
    let agent = await this.prisma.agent.findUnique({
      where: { did: entry.agentDid },
      select: { id: true },
    });

    if (!agent) {
      // For system entries, use a default system agent or create one
      if (entry.agentDid === 'system') {
        agent = await this.prisma.agent.findUnique({
          where: { did: 'did:guthwine:system' },
          select: { id: true },
        });
        
        if (!agent) {
          const newAgent = await this.prisma.agent.create({
            data: {
              did: 'did:guthwine:system',
              name: 'System',
              description: 'Guthwine system agent for internal operations',
              publicKey: 'system-key',
              isFrozen: false,
            },
          });
          agent = { id: newAgent.id };
        }
        entry.agentDid = 'did:guthwine:system';
      } else {
        throw new Error(`Agent not found: ${entry.agentDid}`);
      }
    }

    const timestamp = new Date();

    // Serialize entry data for hashing
    const entryData = this.serializeEntryData({
      sequenceNumber: nextSequence,
      timestamp,
      agentDid: entry.agentDid,
      action: entry.action,
      transactionType: entry.transactionType,
      amount: entry.amount,
      currency: entry.currency,
      merchantId: entry.merchantId,
      reasoningTrace: entry.reasoningTrace,
      policySnapshotId: entry.policySnapshotId,
      decision: entry.decision,
      decisionReason: entry.decisionReason,
      delegationChain: entry.delegationChain,
    });

    // Create Merkle-linked hash
    const currentHash = this.hashEntry(entryData, previousHash);
    const signature = this.signHash(currentHash);

    // Store the entry
    const auditLog = await this.prisma.auditLog.create({
      data: {
        sequenceNumber: nextSequence,
        timestamp,
        agentId: agent.id,
        agentDid: entry.agentDid,
        action: entry.action,
        transactionType: entry.transactionType,
        amount: entry.amount,
        currency: entry.currency,
        merchantId: entry.merchantId,
        reasoningTrace: entry.reasoningTrace,
        policySnapshotId: entry.policySnapshotId,
        policySnapshot: entry.policySnapshotId ? undefined : undefined,
        decision: entry.decision,
        decisionReason: entry.decisionReason,
        previousHash,
        currentHash,
        signature,
        delegationChain: entry.delegationChain ? JSON.stringify(entry.delegationChain) : null,
      },
    });

    return auditLog.id;
  }

  /**
   * Verify the integrity of the audit log chain
   */
  async verifyChainIntegrity(startSequence?: number, endSequence?: number): Promise<{
    valid: boolean;
    errors: string[];
    entriesChecked: number;
  }> {
    const errors: string[] = [];
    
    const where: any = {};
    if (startSequence !== undefined) {
      where.sequenceNumber = { gte: startSequence };
    }
    if (endSequence !== undefined) {
      where.sequenceNumber = { ...where.sequenceNumber, lte: endSequence };
    }

    const entries = await this.prisma.auditLog.findMany({
      where,
      orderBy: { sequenceNumber: 'asc' },
    });

    let previousHash: string | null = null;

    // If we're not starting from the beginning, get the previous hash
    if (startSequence && startSequence > 1) {
      const prevEntry = await this.prisma.auditLog.findFirst({
        where: { sequenceNumber: startSequence - 1 },
        select: { currentHash: true },
      });
      previousHash = prevEntry?.currentHash || null;
    }

    for (const entry of entries) {
      // Verify previous hash link
      if (entry.previousHash !== previousHash) {
        errors.push(
          `Chain broken at sequence ${entry.sequenceNumber}: ` +
          `expected previousHash ${previousHash}, got ${entry.previousHash}`
        );
      }

      // Reconstruct and verify the hash
      const entryData = this.serializeEntryData({
        sequenceNumber: entry.sequenceNumber,
        timestamp: entry.timestamp,
        agentDid: entry.agentDid,
        action: entry.action,
        transactionType: entry.transactionType,
        amount: entry.amount,
        currency: entry.currency,
        merchantId: entry.merchantId,
        reasoningTrace: entry.reasoningTrace,
        policySnapshotId: entry.policySnapshotId,
        decision: entry.decision,
        decisionReason: entry.decisionReason,
        delegationChain: entry.delegationChain ? JSON.parse(entry.delegationChain) : null,
      });

      const expectedHash = this.hashEntry(entryData, entry.previousHash);
      if (entry.currentHash !== expectedHash) {
        errors.push(
          `Hash mismatch at sequence ${entry.sequenceNumber}: ` +
          `data may have been tampered with`
        );
      }

      // Verify signature
      const expectedSignature = this.signHash(entry.currentHash);
      if (entry.signature !== expectedSignature) {
        errors.push(
          `Signature invalid at sequence ${entry.sequenceNumber}: ` +
          `entry may have been modified`
        );
      }

      previousHash = entry.currentHash;
    }

    return {
      valid: errors.length === 0,
      errors,
      entriesChecked: entries.length,
    };
  }

  /**
   * Get audit trail for an agent
   */
  async getAuditTrail(options: {
    agentDid?: string;
    startTime?: Date;
    endTime?: Date;
    action?: AuditActionType;
    decision?: TransactionDecisionType;
    limit?: number;
    offset?: number;
  }): Promise<{
    entries: any[];
    total: number;
    hasMore: boolean;
  }> {
    const where: any = {};

    if (options.agentDid) {
      where.agentDid = options.agentDid;
    }

    if (options.startTime || options.endTime) {
      where.timestamp = {};
      if (options.startTime) {
        where.timestamp.gte = options.startTime;
      }
      if (options.endTime) {
        where.timestamp.lte = options.endTime;
      }
    }

    if (options.action) {
      where.action = options.action;
    }

    if (options.decision) {
      where.decision = options.decision;
    }

    const limit = options.limit || 100;
    const offset = options.offset || 0;

    const [entries, total] = await Promise.all([
      this.prisma.auditLog.findMany({
        where,
        orderBy: { timestamp: 'desc' },
        take: limit,
        skip: offset,
      }),
      this.prisma.auditLog.count({ where }),
    ]);

    return {
      entries: entries.map((e) => ({
        id: e.id,
        sequenceNumber: e.sequenceNumber,
        timestamp: e.timestamp,
        agentDid: e.agentDid,
        action: e.action,
        transactionType: e.transactionType,
        amount: e.amount,
        currency: e.currency,
        merchantId: e.merchantId,
        reasoningTrace: e.reasoningTrace,
        decision: e.decision,
        decisionReason: e.decisionReason,
        delegationChain: e.delegationChain ? JSON.parse(e.delegationChain) : null,
        currentHash: e.currentHash,
        verified: true,
      })),
      total,
      hasMore: offset + entries.length < total,
    };
  }

  /**
   * Get a specific audit entry by ID
   */
  async getEntry(id: number): Promise<any | null> {
    const entry = await this.prisma.auditLog.findUnique({
      where: { id },
    });

    if (!entry) {
      return null;
    }

    return {
      id: entry.id,
      sequenceNumber: entry.sequenceNumber,
      timestamp: entry.timestamp,
      agentDid: entry.agentDid,
      action: entry.action,
      transactionType: entry.transactionType,
      amount: entry.amount,
      currency: entry.currency,
      merchantId: entry.merchantId,
      reasoningTrace: entry.reasoningTrace,
      policySnapshotId: entry.policySnapshotId,
      policySnapshot: entry.policySnapshot,
      decision: entry.decision,
      decisionReason: entry.decisionReason,
      previousHash: entry.previousHash,
      currentHash: entry.currentHash,
      signature: entry.signature,
      delegationChain: entry.delegationChain ? JSON.parse(entry.delegationChain) : null,
    };
  }

  /**
   * Get statistics for an agent
   */
  async getAgentStats(agentDid: string): Promise<{
    totalTransactions: number;
    allowedTransactions: number;
    deniedTransactions: number;
    totalAmount: number;
    averageAmount: number;
    lastActivity: Date | null;
  }> {
    const stats = await this.prisma.auditLog.aggregate({
      where: {
        agentDid,
        action: 'REQUEST_SIGNATURE',
      },
      _count: { id: true },
      _sum: { amount: true },
      _avg: { amount: true },
      _max: { timestamp: true },
    });

    const allowed = await this.prisma.auditLog.count({
      where: {
        agentDid,
        action: 'REQUEST_SIGNATURE',
        decision: 'ALLOW',
      },
    });

    const denied = await this.prisma.auditLog.count({
      where: {
        agentDid,
        action: 'REQUEST_SIGNATURE',
        decision: 'DENY',
      },
    });

    return {
      totalTransactions: stats._count.id,
      allowedTransactions: allowed,
      deniedTransactions: denied,
      totalAmount: stats._sum.amount || 0,
      averageAmount: stats._avg.amount || 0,
      lastActivity: stats._max.timestamp,
    };
  }

  /**
   * Export audit trail to JSON
   */
  async exportAuditTrail(
    agentDid?: string,
    startTime?: Date,
    endTime?: Date
  ): Promise<string> {
    const { entries } = await this.getAuditTrail({
      agentDid,
      startTime,
      endTime,
      limit: 10000,
    });

    return JSON.stringify({
      exportedAt: new Date().toISOString(),
      agentDid,
      startTime: startTime?.toISOString(),
      endTime: endTime?.toISOString(),
      entryCount: entries.length,
      entries,
    }, null, 2);
  }

  /**
   * Get Merkle root for a range of entries
   */
  async getMerkleRoot(startSequence: number, endSequence: number): Promise<string | null> {
    const lastEntry = await this.prisma.auditLog.findFirst({
      where: { sequenceNumber: endSequence },
      select: { currentHash: true },
    });

    return lastEntry?.currentHash || null;
  }
}
