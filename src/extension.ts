import * as crypto from 'crypto';
import * as vscode from 'vscode';
import { SessionVault } from './sessionVault';

const SALT_KEY = 'dmasker.sessionSalt.v1';

function getConfigValues(): { maxDateShiftDays: number; showMaskSummary: boolean } {
  const cfg = vscode.workspace.getConfiguration('dmasker');
  return {
    maxDateShiftDays: cfg.get<number>('dateShiftDays', 1095),
    showMaskSummary: cfg.get<boolean>('showMaskSummary', true)
  };
}

async function readReferences(refs: readonly vscode.ChatPromptReference[]): Promise<string> {
  const chunks: string[] = [];

  for (const ref of refs) {
    if (typeof ref.value === 'string') {
      chunks.push(ref.value);
    } else if (ref.value instanceof vscode.Uri) {
      try {
        const doc = await vscode.workspace.openTextDocument(ref.value);
        const rel = vscode.workspace.asRelativePath(ref.value);
        chunks.push(`\n--- Attached File: ${rel} ---\n${doc.getText()}`);
      } catch (err) {
        chunks.push(`\n--- Unreadable File: ${ref.value.toString()} (${String(err)}) ---`);
      }
    } else if (ref.value instanceof vscode.Location) {
      try {
        const doc = await vscode.workspace.openTextDocument(ref.value.uri);
        const rel = vscode.workspace.asRelativePath(ref.value.uri);
        chunks.push(`\n--- Selection: ${rel} ---\n${doc.getText(ref.value.range)}`);
      } catch (err) {
        chunks.push(`\n--- Unreadable Selection (${String(err)}) ---`);
      }
    }
  }

  return chunks.join('\n');
}

function formatSummary(counts: Record<string, number>, total: number): string {
  if (total === 0) {
    return '> **DMasker Guard:** No PII patterns detected in prompt or attached context.\n\n';
  }
  const breakdown = Object.entries(counts)
    .map(([k, v]) => `${k}: ${v}`)
    .join(', ');
  return `> **DMasker Guard:** Masked **${total}** item(s) (${breakdown}) before sending to LLM; rehydrating response.\n\n`;
}

export function activate(context: vscode.ExtensionContext): void {
  let salt = context.globalState.get<string>(SALT_KEY);
  if (!salt) {
    salt = crypto.randomUUID();
    void context.globalState.update(SALT_KEY, salt);
  }

  const outboundLog = vscode.window.createOutputChannel('DMasker Outbound Inspector', { log: true });
  context.subscriptions.push(outboundLog);

  const initialCfg = getConfigValues();
  const vault = new SessionVault(salt, initialCfg.maxDateShiftDays);

  context.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('dmasker.dateShiftDays')) {
        const updated = getConfigValues();
        const currentSalt = context.globalState.get<string>(SALT_KEY) ?? salt!;
        vault.reconfigure(currentSalt, updated.maxDateShiftDays);
        outboundLog.info(`[vault] Reconfigured dateShiftDays=${updated.maxDateShiftDays}; vault cleared.`);
      }
    })
  );

  const chatHandler: vscode.ChatRequestHandler = async (
    request: vscode.ChatRequest,
    _chatContext: vscode.ChatContext,
    stream: vscode.ChatResponseStream,
    token: vscode.CancellationToken
  ) => {
    const { showMaskSummary } = getConfigValues();
    stream.progress('Scanning and deterministically masking PII locally...');

    const refText = await readReferences(request.references);
    const fullInput = refText ? `${request.prompt}\n${refText}` : request.prompt;

    const maskReport = vault.maskText(fullInput);

    if (showMaskSummary) {
      stream.markdown(formatSummary(maskReport.categories, maskReport.maskedCount));
    }

    const models = await vscode.lm.selectChatModels();
    if (!models || models.length === 0) {
      stream.markdown('No language model is currently available in VS Code.');
      return;
    }

    const chosenModel = models[0];
    const systemInstruction =
      'You are a helpful engineering assistant. Preserve all placeholder values, emails, dates, numbers, and identifiers exactly as provided so they can be post-processed cleanly.';
    const outboundContent = `${systemInstruction}\n\n${maskReport.maskedText}`;

    const vaultEntries = vault.entries();
    const mappingSummary =
      vaultEntries.length > 0
        ? vaultEntries.map(([fakeVal, realVal]) => `"${fakeVal}" => "${realVal}"`).join(' | ')
        : '(empty)';

    outboundLog.info(
      `[vault] activeEntries=${vault.size} maxTokenLen=${vault.maxFakeTokenLength} mappings=${mappingSummary}`
    );
    outboundLog.info('=== OUTBOUND PAYLOAD SENT TO MODEL ===');
    outboundLog.info(outboundContent);
    outboundLog.info('=== END OUTBOUND PAYLOAD ===');

    const messages = [
      vscode.LanguageModelChatMessage.User(outboundContent)
    ];

    stream.progress(`Sending masked payload to ${chosenModel.family || chosenModel.name}...`);

    let fullRawResponse = '';

    try {
      const chatResponse = await chosenModel.sendRequest(messages, {}, token);

      for await (const fragment of chatResponse.text) {
        if (token.isCancellationRequested) {
          break;
        }
        fullRawResponse += fragment;
      }

      const finalOutput =
        vault.size > 0 ? vault.rehydrateText(fullRawResponse) : fullRawResponse;
      stream.markdown(finalOutput);
      outboundLog.info('[rehydrate-verify] Emitted fully rehydrated response.');
    } catch (err) {
      if (fullRawResponse.length > 0) {
        const fallback =
          vault.size > 0 ? vault.rehydrateText(fullRawResponse) : fullRawResponse;
        stream.markdown(fallback);
      }
      stream.markdown(`\n\n> **Error:** ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const participant = vscode.chat.createChatParticipant('dmasker.guard', chatHandler);
  participant.iconPath = new vscode.ThemeIcon('shield');

  const clearVaultCmd = vscode.commands.registerCommand('dmasker.clearVault', () => {
    vault.clear();
    outboundLog.info('[vault] Cleared session vault via command.');
    void vscode.window.showInformationMessage('DMasker session PII vault cleared.');
  });

  const rotateSaltCmd = vscode.commands.registerCommand('dmasker.rotateSalt', async () => {
    const newSalt = crypto.randomUUID();
    await context.globalState.update(SALT_KEY, newSalt);
    const updatedCfg = getConfigValues();
    vault.reconfigure(newSalt, updatedCfg.maxDateShiftDays);
    outboundLog.info('[vault] Rotated session salt and cleared vault.');
    void vscode.window.showInformationMessage('DMasker session salt rotated and vault cleared.');
  });

  context.subscriptions.push(participant, clearVaultCmd, rotateSaltCmd);
}

export function deactivate(): void {}