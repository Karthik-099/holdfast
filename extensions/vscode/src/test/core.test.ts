import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import {
  DiagnosticSeverity, byFile, isRelevant, parseFindings, ruleDocsUrl, severityFromMessage, summary, toDiagnostics, wrapServers, wrappable,
} from '../core';

const sample = JSON.stringify([
  { rule: 'ws/mcp-unpinned-package', severity: 'high', file: '.mcp.json', line: 4, message: 'npx runs whatever version is latest.', fix: 'Pin an exact version.' },
  { rule: 'ws/rules-invisible-unicode', severity: 'critical', file: 'AGENTS.md', line: 12, message: 'Hidden Unicode tag characters.', fix: 'Remove them.' },
  { rule: 'ws/gha-agent-untrusted-trigger', severity: 'medium', file: '.github/workflows/ai.yml', message: 'Agent on pull_request_target.', fix: '' },
  { rule: 'ws/unparsed', severity: 'low', file: '.cursor/mcp.json', line: 0, message: 'not checked', fix: 'Fix the JSON.' },
]);

test('parseFindings accepts scan --json output and an empty result', () => {
  assert.equal(parseFindings(sample).length, 4);
  assert.deepEqual(parseFindings('[]\n'), []);
  assert.throws(() => parseFindings('{"error":"x"}'), /JSON array/);
  assert.throws(() => parseFindings('not json'));
});

test('toDiagnostics maps severity, 0-based line, rule code and fix hint', () => {
  const d = toDiagnostics(parseFindings(sample));
  assert.deepEqual(d[0], {
    file: '.mcp.json', line: 3, severity: DiagnosticSeverity.Error, code: 'ws/mcp-unpinned-package', severityName: 'high',
    message: '[high] npx runs whatever version is latest.\nFix: Pin an exact version.',
  });
  assert.equal(d[1].severity, DiagnosticSeverity.Error); // critical
  assert.equal(d[2].severity, DiagnosticSeverity.Warning); // medium
  assert.equal(d[2].line, 0); // no line: first line
  assert.equal(d[2].message, '[medium] Agent on pull_request_target.'); // empty fix not appended
  assert.equal(d[3].severity, DiagnosticSeverity.Information); // low
  assert.equal(d[3].line, 0); // line 0 clamps
});

test('byFile groups and summary counts in severity order', () => {
  const f = parseFindings(sample);
  assert.equal(byFile(toDiagnostics(f)).size, 4);
  assert.equal(summary(f), '1 critical · 1 high · 1 medium · 1 low');
  assert.equal(summary([]), 'clean');
});

test('ruleDocsUrl encodes the rule id', () => {
  assert.equal(ruleDocsUrl('https://docs.example.com/r?q={rule}', 'ws/unparsed'), 'https://docs.example.com/r?q=ws%2Funparsed');
  for (const t of ['file:///etc/passwd?{rule}', 'vscode://evil/{rule}', 'javascript:alert(1)//{rule}', ' https://x/{rule}']) {
    assert.equal(ruleDocsUrl(t, 'r'), '', t);
  }
});

test('isRelevant follows the scanner file list', () => {
  for (const p of ['.mcp.json', 'svc/.cursor/mcp.json', '.claude/settings.json', '.claude/agents/x.md', 'AGENTS.md',
    'pkg/CLAUDE.md', '.cursorrules', '.github/workflows/ci.yml', 'tools/team-mcp.json']) {
    assert.ok(isRelevant(p), p);
  }
  for (const p of ['README.md', 'src/index.ts', 'package.json', '.github/dependabot.yml']) assert.ok(!isRelevant(p), p);
});

test('wrapServers wraps stdio servers once, keeps other keys, skips remote ones', () => {
  const cfg = {
    mcpServers: {
      files: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@1.0.0', '.'], env: { A: '1' } },
      remote: { type: 'http', url: 'https://mcp.example.com/mcp' },
      done: { command: 'holdfast', args: ['guard', '--', 'x'] },
    },
  };
  assert.deepEqual(wrappable(cfg), ['files']);
  const out = wrapServers(cfg, ['files', 'remote', 'done']) as typeof cfg;
  assert.deepEqual(out.mcpServers.files, {
    command: 'holdfast',
    args: ['guard', '--pin', '.holdfast/pins/files.json', '--', 'npx', '-y', '@modelcontextprotocol/server-filesystem@1.0.0', '.'],
    env: { A: '1' },
  });
  assert.deepEqual(out.mcpServers.remote, cfg.mcpServers.remote);
  assert.deepEqual(out.mcpServers.done, cfg.mcpServers.done);
  assert.equal(cfg.mcpServers.files.command, 'npx'); // input untouched
  assert.deepEqual(wrappable(out), []);
  assert.deepEqual(wrappable({ servers: { s: { command: 'uvx', args: ['mcp-server-git'] } } }), ['s']); // .vscode/mcp.json shape
});

test('severityFromMessage reads the prefix toDiagnostics writes', () => {
  const [d] = toDiagnostics([{ rule: 'r', severity: 'critical', file: 'a', line: 1, message: 'm', fix: '' }]);
  assert.equal(severityFromMessage(d.message), 'critical');
  assert.equal(severityFromMessage('plain'), undefined);
});
