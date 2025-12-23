/**
 * Guthwine - Sovereign Governance Layer for AI Agents
 * 
 * The Trust and Authorization Layer for Agentic Commerce
 * 
 * This is the main entry point that can run as:
 * 1. MCP Server (for AI agent integration)
 * 2. HTTP API Server (for direct integration)
 * 3. Library (for programmatic use)
 */

import { runMCPServer } from './mcp-server.js';
import { runHTTPServer } from './http-server.js';
import { GuthwineService } from './services/GuthwineService.js';

// Export all services and types for library use
export * from './services/index.js';
export * from './types/index.js';
export { createMCPServer, runMCPServer } from './mcp-server.js';
export { createHTTPServer, runHTTPServer } from './http-server.js';

// Main function
async function main(): Promise<void> {
  const mode = process.env.GUTHWINE_MODE || process.argv[2] || 'mcp';

  console.error(`Starting Guthwine in ${mode} mode...`);

  switch (mode) {
    case 'mcp':
      await runMCPServer();
      break;

    case 'http':
      const port = parseInt(process.env.PORT || '3000', 10);
      await runHTTPServer(port);
      break;

    case 'both':
      // Run both servers
      const httpPort = parseInt(process.env.PORT || '3000', 10);
      await Promise.all([
        runMCPServer(),
        runHTTPServer(httpPort),
      ]);
      break;

    default:
      console.error(`Unknown mode: ${mode}`);
      console.error('Usage: guthwine [mcp|http|both]');
      process.exit(1);
  }
}

// Run if this is the main module
main().catch((error) => {
  console.error('Fatal error:', error);
  process.exit(1);
});
