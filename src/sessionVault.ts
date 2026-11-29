import { DeterministicEngine } from './deterministicEngine';

export interface MaskReport {
  maskedText: string;
  maskedCount: number;
  categories: Record<string, number>;
}

const PII_KEY_NAMES = new Set([
  'email', 'e_mail', 'mail', 'user_email', 'customer_email',
  'phone', 'phone_number', 'mobile', 'mobile_number', 'cell', 'telephone',
  'ssn', 'social_security', 'social_security_number', 'national_id', 'pan', 'aadhaar',
  'dob', 'date_of_birth', 'birth_date', 'birthdate',
  'dod', 'date_of_death', 'death_date',
  'credit_card', 'card_number', 'cc_num', 'cc_number', 'card_no',
  'account_number', 'acct_no', 'account_no', 'iban', 'routing_number',
  'policy_number', 'policy_no', 'member_id', 'mrn', 'patient_id',
  'license_number', 'passport_number', 'driver_license',
  'first_name', 'firstname', 'given_name',
  'last_name', 'lastname', 'surname', 'family_name',
  'full_name', 'fullname', 'name', 'customer_name', 'user_name', 'employee_name', 'patient_name',
  'address', 'street', 'street_address', 'mailing_address', 'home_address',
  'city', 'zip', 'zip_code', 'zipcode', 'postal_code', 'postcode',
  'ip', 'ip_address', 'client_ip'
]);

const NON_PII_VALUES = new Set([
  'null', 'none', 'nil', 'nan', 'true', 'false', 'undefined', 'n/a', 'na', 'unknown', 'string', 'number', 'boolean', 'date', 'text', 'varchar', 'int', 'integer'
]);

export class SessionVault {
  private readonly forwardMap = new Map<string, string>();
  private readonly reverseMap = new Map<string, string>();
  private engine: DeterministicEngine;

  constructor(salt: string, maxDateShiftDays: number = 365 * 3) {
    this.engine = new DeterministicEngine(salt, maxDateShiftDays);
  }

  reconfigure(salt: string, maxDateShiftDays: number): void {
    this.engine = new DeterministicEngine(salt, maxDateShiftDays);
    this.clear();
  }

  clear(): void {
    this.forwardMap.clear();
    this.reverseMap.clear();
  }

  get size(): number {
    return this.reverseMap.size;
  }

  get maxFakeTokenLength(): number {
    let maxLen = 0;
    for (const fakeToken of this.reverseMap.keys()) {
      if (fakeToken.length > maxLen) {
        maxLen = fakeToken.length;
      }
    }
    return maxLen;
  }

  public entries(): Array<[string, string]> {
    return Array.from(this.reverseMap.entries());
  }

  private isPiiKey(rawKey: string): boolean {
    const normalized = rawKey.trim().toLowerCase().replace(/^["'`]+|["'`]+$/g, '');
    return PII_KEY_NAMES.has(normalized);
  }

  private register(
    realValue: string,
    category: string,
    generator: (val: string) => string,
    counts: Record<string, number>
  ): string {
    const existing = this.forwardMap.get(realValue);
    if (existing) {
      counts[category] = (counts[category] ?? 0) + 1;
      return existing;
    }

    let fakeValue = generator(realValue);
    if (this.reverseMap.has(fakeValue) && this.reverseMap.get(fakeValue) !== realValue) {
      fakeValue = `${fakeValue}_${this.engine.maskAlnumPreserve('x4')}`;
    }

    this.forwardMap.set(realValue, fakeValue);
    this.reverseMap.set(fakeValue, realValue);
    counts[category] = (counts[category] ?? 0) + 1;
    return fakeValue;
  }

  private protect(
    realValue: string,
    category: string,
    generator: (val: string) => string,
    counts: Record<string, number>,
    sentinels: Map<string, string>
  ): string {
    const fakeValue = this.register(realValue, category, generator, counts);
    const sentinel = `@@DMASK_S_${sentinels.size}@@`;
    sentinels.set(sentinel, fakeValue);
    return sentinel;
  }

  private maskByColumnName(
    colName: string,
    value: string,
    counts: Record<string, number>,
    sentinels: Map<string, string>
  ): string {
    const trimmed = value.trim();
    if (!trimmed || trimmed.includes('@@DMASK_S_') || NON_PII_VALUES.has(trimmed.toLowerCase())) {
      return value;
    }

    const keyLower = colName.trim().toLowerCase().replace(/^["'`]+|["'`]+$/g, '');
    let category: string | null = null;
    let fn: ((v: string) => string) | null = null;

    if (keyLower.includes('email') || keyLower === 'mail') {
      category = 'email';
      fn = (v) => this.engine.maskEmail(v);
    } else if (keyLower.includes('phone') || keyLower.includes('mobile') || keyLower === 'cell' || keyLower === 'telephone') {
      category = 'phone';
      fn = (v) => this.engine.maskPhone(v);
    } else if (keyLower.includes('ssn') || keyLower.includes('social_security') || keyLower === 'national_id' || keyLower === 'pan' || keyLower === 'aadhaar') {
      category = 'ssn';
      fn = (v) => this.engine.maskSsn(v);
    } else if (keyLower.includes('dob') || keyLower.includes('birth')) {
      category = 'dob';
      fn = (v) => this.engine.maskDate(v, 'dob');
    } else if (keyLower.includes('dod') || keyLower.includes('death')) {
      category = 'dod';
      fn = (v) => this.engine.maskDate(v, 'dod');
    } else if (keyLower.includes('date') || keyLower.endsWith('_at')) {
      category = 'date';
      fn = (v) => this.engine.maskDate(v, 'generic');
    } else if (keyLower.includes('card') || keyLower.startsWith('cc_')) {
      category = 'credit_card';
      fn = (v) => this.engine.maskCreditCard(v);
    } else if (keyLower.includes('first_name') || keyLower === 'firstname' || keyLower === 'given_name') {
      category = 'first_name';
      fn = (v) => this.engine.maskFirstName(v);
    } else if (keyLower.includes('last_name') || keyLower === 'lastname' || keyLower === 'surname' || keyLower === 'family_name') {
      category = 'last_name';
      fn = (v) => this.engine.maskLastName(v);
    } else if (keyLower === 'full_name' || keyLower === 'fullname' || keyLower === 'name' || keyLower.endsWith('_name')) {
      category = 'full_name';
      fn = (v) => this.engine.maskFullName(v);
    } else if (keyLower.includes('address') || keyLower === 'street') {
      category = 'address';
      fn = (v) => this.engine.maskAddress(v);
    } else if (keyLower === 'city') {
      category = 'city';
      fn = (v) => this.engine.maskCityState(v);
    } else if (keyLower.includes('zip') || keyLower.includes('postal') || keyLower === 'postcode') {
      category = 'postal_code';
      fn = (v) => this.engine.maskAlnumPreserve(v);
    } else if (keyLower === 'ip' || keyLower === 'ip_address' || keyLower === 'client_ip') {
      category = 'ip_address';
      fn = (v) => this.engine.maskIpAddress(v);
    } else if (
      keyLower.includes('account') ||
      keyLower.includes('acct') ||
      keyLower.includes('iban') ||
      keyLower.includes('routing') ||
      keyLower.includes('policy') ||
      keyLower.includes('member_id') ||
      keyLower.includes('mrn') ||
      keyLower.includes('patient_id') ||
      keyLower.includes('license') ||
      keyLower.includes('passport')
    ) {
      category = keyLower;
      fn = (v) => this.engine.maskAlnumPreserve(v);
    }

    if (!category || !fn) {
      return value;
    }

    const masked = this.protect(trimmed, category, fn, counts, sentinels);
    return value.replace(trimmed, masked);
  }

  /**
   * Quote-aware CSV / SQL tuple splitter so values like '65, dd street, mumbai' stay intact.
   */
  private splitDelimitedRow(row: string, delimiter: string = ','): string[] {
    const cells: string[] = [];
    let current = '';
    let quoteChar: string | null = null;

    for (let i = 0; i < row.length; i++) {
      const ch = row[i];
      if (quoteChar) {
        current += ch;
        if (ch === quoteChar && row[i - 1] !== '\\') {
          quoteChar = null;
        }
      } else if (ch === '\'' || ch === '"') {
        quoteChar = ch;
        current += ch;
      } else if (ch === delimiter) {
        cells.push(current);
        current = '';
      } else {
        current += ch;
      }
    }
    cells.push(current);
    return cells;
  }

  /**
   * Masks single-row and multi-row SQL INSERT statements:
   * INSERT INTO tbl (col1, col2) VALUES ('v1', 'v2'), ('v3', 'v4')
   */
  private maskSqlInserts(
    text: string,
    counts: Record<string, number>,
    sentinels: Map<string, string>
  ): string {
    const insertHeaderRegex =
      /\bINSERT\s+INTO\s+[\w."`]+\s*\(([^)]+)\)\s*VALUES\s*/gi;

    let result = '';
    let lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = insertHeaderRegex.exec(text)) !== null) {
      const cols = this.splitDelimitedRow(match[1], ',').map((c) =>
        c.trim().replace(/^["`[\]]+|["`[\]]+$/g, '')
      );
      const valuesStart = match.index + match[0].length;
      result += text.slice(lastIndex, valuesStart);

      // Parse one or more (...) value tuples
      let cursor = valuesStart;
      while (cursor < text.length) {
        while (cursor < text.length && /\s/.test(text[cursor])) {
          result += text[cursor];
          cursor++;
        }
        if (text[cursor] !== '(') {
          break;
        }

        // Find matching closing ')' accounting for quotes
        let depth = 0;
        let quoteChar: string | null = null;
        let tupleEnd = cursor;
        for (; tupleEnd < text.length; tupleEnd++) {
          const ch = text[tupleEnd];
          if (quoteChar) {
            if (ch === quoteChar && text[tupleEnd - 1] !== '\\') {
              quoteChar = null;
            }
          } else if (ch === '\'' || ch === '"') {
            quoteChar = ch;
          } else if (ch === '(') {
            depth++;
          } else if (ch === ')') {
            depth--;
            if (depth === 0) {
              break;
            }
          }
        }

        if (depth !== 0) {
          break;
        }

        const tupleInner = text.slice(cursor + 1, tupleEnd);
        const rawVals = this.splitDelimitedRow(tupleInner, ',');

        if (rawVals.length === cols.length) {
          const maskedVals = rawVals.map((rawVal, idx) => {
            const m = rawVal.match(/^(\s*['"]?)([\s\S]*?)(['"]?\s*)$/);
            if (!m) {
              return rawVal;
            }
            const [, lead, inner, trail] = m;
            const maskedInner = this.maskByColumnName(cols[idx], inner, counts, sentinels);
            return `${lead}${maskedInner}${trail}`;
          });
          result += `(${maskedVals.join(',')})`;
        } else {
          result += `(${tupleInner})`;
        }

        cursor = tupleEnd + 1;
        while (cursor < text.length && /\s/.test(text[cursor])) {
          result += text[cursor];
          cursor++;
        }
        if (text[cursor] === ',') {
          result += ',';
          cursor++;
        } else {
          break;
        }
      }

      lastIndex = cursor;
      insertHeaderRegex.lastIndex = cursor;
    }

    result += text.slice(lastIndex);
    return result;
  }

  /**
   * Masks contiguous CSV / TSV blocks whose header line contains PII column names.
   */
  private maskDelimitedBlocks(
    text: string,
    counts: Record<string, number>,
    sentinels: Map<string, string>
  ): string {
    const lines = text.split('\n');
    let i = 0;

    while (i < lines.length) {
      const headerLine = lines[i];
      const delimiter = headerLine.includes('\t') ? '\t' : headerLine.includes(',') ? ',' : null;
      if (!delimiter) {
        i++;
        continue;
      }

      const headers = this.splitDelimitedRow(headerLine, delimiter).map((h) => h.trim());
      const piiColIndexes = headers
        .map((h, idx) => ({ h, idx }))
        .filter(({ h }) => this.isPiiKey(h));

      if (headers.length < 2 || piiColIndexes.length === 0) {
        i++;
        continue;
      }

      let rowIdx = i + 1;
      while (rowIdx < lines.length && lines[rowIdx].trim().length > 0) {
        const cells = this.splitDelimitedRow(lines[rowIdx], delimiter);
        if (cells.length !== headers.length) {
          break;
        }
        for (const { h, idx } of piiColIndexes) {
          const m = cells[idx].match(/^(\s*["']?)([\s\S]*?)(["']?\s*)$/);
          if (m) {
            const [, lead, inner, trail] = m;
            cells[idx] = `${lead}${this.maskByColumnName(h, inner, counts, sentinels)}${trail}`;
          }
        }
        lines[rowIdx] = cells.join(delimiter);
        rowIdx++;
      }

      i = rowIdx > i + 1 ? rowIdx : i + 1;
    }

    return lines.join('\n');
  }

  maskText(input: string): MaskReport {
    const counts: Record<string, number> = {};
    const sentinels = new Map<string, string>();

    // Strip Copilot's injected <skills> and <agents> XML blocks before scanning
    let text = input
      .replace(/<skills>[\s\S]*?<\/skills>/gi, '')
      .replace(/<agents>[\s\S]*?<\/agents>/gi, '')
      .trim();

    // 1. SQL INSERT statements (single or multi-row, comma-safe)
    text = this.maskSqlInserts(text, counts, sentinels);

    // 2. CSV / TSV blocks with PII headers
    text = this.maskDelimitedBlocks(text, counts, sentinels);

    // 3. Explicit key: value or key=value pairs (JSON, YAML, SQL WHERE, logs)
    const kvRegex =
      /(["'`]?\b[A-Za-z_][A-Za-z0-9_]*\b["'`]?)([ \t]*[:=][ \t]*)(?:'([^'\n\r]+)'|"([^"\n\r]+)"|((?:(?!\s+(?:(?:where|and|or)\b\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=)[^"'\n\r;}{()])+))/gi;

    text = text.replace(
      kvRegex,
      (
        full,
        rawKey: string,
        sep: string,
        singleQuotedVal: string | undefined,
        doubleQuotedVal: string | undefined,
        unquotedVal: string | undefined
      ) => {
        if (!this.isPiiKey(rawKey)) {
          return full;
        }

        const cleanKey = rawKey.replace(/^["'`]+|["'`]+$/g, '').toLowerCase();

        if (singleQuotedVal !== undefined) {
          const trimmed = singleQuotedVal.trim();
          if (!trimmed || trimmed.includes('@@DMASK_S_') || NON_PII_VALUES.has(trimmed.toLowerCase())) {
            return full;
          }
          const masked = this.maskByColumnName(rawKey, trimmed, counts, sentinels);
          return `${rawKey}${sep}'${singleQuotedVal.replace(trimmed, masked)}'`;
        }

        if (doubleQuotedVal !== undefined) {
          const trimmed = doubleQuotedVal.trim();
          if (!trimmed || trimmed.includes('@@DMASK_S_') || NON_PII_VALUES.has(trimmed.toLowerCase())) {
            return full;
          }
          const masked = this.maskByColumnName(rawKey, trimmed, counts, sentinels);
          return `${rawKey}${sep}"${doubleQuotedVal.replace(trimmed, masked)}"`;
        }

        let valToProcess = unquotedVal ?? '';
        let trailingSuffix = '';
        if (!cleanKey.includes('address')) {
          const clauseSplit = valToProcess.match(/^(.*?)(\s+(?:and|or)\b.*|,.*)$/i);
          if (clauseSplit) {
            valToProcess = clauseSplit[1];
            trailingSuffix = clauseSplit[2];
          }
        }

        const trimmed = valToProcess.trim();
        if (!trimmed || trimmed.includes('@@DMASK_S_') || NON_PII_VALUES.has(trimmed.toLowerCase())) {
          return full;
        }
        const masked = this.maskByColumnName(rawKey, trimmed, counts, sentinels);
        return `${rawKey}${sep}${valToProcess.replace(trimmed, masked)}${trailingSuffix}`;
      }
    );

    // 4. Start-of-line space-separated "key value" lines (e.g. "name tony jacob", "address 65, dd street, mumbai")
    const lineKvRegex =
      /^([ \t]*)([A-Za-z_][A-Za-z0-9_]*)([ \t]+)([^\n\r:=]+)$/gm;

    text = text.replace(
      lineKvRegex,
      (full, indent: string, rawKey: string, sep: string, rawVal: string) => {
        if (!this.isPiiKey(rawKey)) {
          return full;
        }
        const trimmed = rawVal.trim();
        if (!trimmed || trimmed.includes('@@DMASK_S_') || NON_PII_VALUES.has(trimmed.toLowerCase())) {
          return full;
        }
        const masked = this.maskByColumnName(rawKey, trimmed, counts, sentinels);
        return `${indent}${rawKey}${sep}${rawVal.replace(trimmed, masked)}`;
      }
    );

    // 5. Emails
    const emailRegex = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
    text = text.replace(emailRegex, (match) =>
      this.protect(match, 'email', (v) => this.engine.maskEmail(v), counts, sentinels)
    );

    // 6. Dates BEFORE phone numbers
    const dateRegex =
      /\b(?:\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/]\d{2}[-/]\d{4})\b/g;
    text = text.replace(dateRegex, (match) =>
      this.protect(match, 'date', (v) => this.engine.maskDate(v, 'generic'), counts, sentinels)
    );

    // 7. SSN pattern (123-45-6789)
    const ssnRegex = /\b\d{3}-\d{2}-\d{4}\b/g;
    text = text.replace(ssnRegex, (match) =>
      this.protect(match, 'ssn', (v) => this.engine.maskSsn(v), counts, sentinels)
    );

    // 8. Credit card sequences (13-19 digits)
    const ccRegex = /\b(?:\d[ -]*?){13,19}\b/g;
    text = text.replace(ccRegex, (match) => {
      const digitsOnly = match.replace(/\D/g, '');
      if (digitsOnly.length < 13 || digitsOnly.length > 19) {
        return match;
      }
      return this.protect(match, 'credit_card', (v) => this.engine.maskCreditCard(v), counts, sentinels);
    });

    // 9. Phone numbers
    const phoneRegex =
      /(?:\+\d{1,3}[\s.-]?|\(\d{2,4}\)[\s.-]?)(?:\d[\s.-]?){6,13}\d|\b(?:\d{3}[\s.-]){2}\d{4}\b/g;
    text = text.replace(phoneRegex, (match) => {
      const digitsOnly = match.replace(/\D/g, '');
      if (digitsOnly.length < 8 || digitsOnly.length > 15) {
        return match;
      }
      return this.protect(match, 'phone', (v) => this.engine.maskPhone(v), counts, sentinels);
    });

    // 10. IPv4 addresses
    const ipv4Regex = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
    text = text.replace(ipv4Regex, (match) =>
      this.protect(match, 'ip_address', (v) => this.engine.maskIpAddress(v), counts, sentinels)
    );

    // 11. Prose salutation names ("Hi Arjun Sharma," / "Dear Ms. Priya Nair,")
    const salutationRegex =
      /\b(Hi|Hello|Dear|Attn|Attention)\s+((?:(?:Mr|Mrs|Ms|Miss|Dr|Prof)\.?\s+)?[A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){1,2})(?=[,\n\r.!?])/g;
    text = text.replace(salutationRegex, (_full, greeting: string, personName: string) => {
      const maskedName = this.protect(
        personName.trim(),
        'full_name',
        (v) => this.engine.maskFullName(v),
        counts,
        sentinels
      );
      return `${greeting} ${maskedName}`;
    });

    // Replace all sentinels with their final fake values
    for (const [sentinel, fakeValue] of sentinels.entries()) {
      text = text.split(sentinel).join(fakeValue);
    }

    const maskedCount = Object.values(counts).reduce((a, b) => a + b, 0);
    return {
      maskedText: text,
      maskedCount,
      categories: counts
    };
  }

  rehydrateText(llmChunk: string): string {
    if (this.reverseMap.size === 0 || !llmChunk) {
      return llmChunk;
    }

    const entries = Array.from(this.reverseMap.entries()).sort(
      (a, b) => b[0].length - a[0].length
    );

    let out = llmChunk;
    for (const [fakeToken, realValue] of entries) {
      const cleanFake = fakeToken.trim();
      if (!cleanFake) {
        continue;
      }
      const escaped = cleanFake.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      out = out.replace(new RegExp(escaped, 'gi'), () => realValue);
    }
    return out;
  }
}