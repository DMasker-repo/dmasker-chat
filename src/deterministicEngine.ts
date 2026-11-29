import * as crypto from 'crypto';

const FIRST_NAMES = [
  'Aarav', 'Maya', 'Liam', 'Nora', 'Rohan', 'Elena', 'Dev', 'Sora',
  'Kabir', 'Freja', 'Noah', 'Ananya', 'Lucas', 'Mira', 'Arjun', 'Clara',
  'Vikram', 'Hannah', 'Ishaan', 'Sofia', 'Nikhil', 'Astrid', 'Kiran', 'Leah'
];

const LAST_NAMES = [
  'Nair', 'Lindqvist', 'Patel', 'Kowalski', 'Menon', 'Berg', 'Rao', 'Vance',
  'Sharma', 'Sato', 'Kulkarni', 'Nieminen', 'Das', 'Holm', 'Iyer', 'Weber',
  'Verma', 'Bauer', 'Pillai', 'Korhonen', 'Reddy', 'Moreau', 'Joshi', 'Keller'
];

const EMAIL_DOMAINS = [
  'example.org',
  'masked.local',
  'testmail.invalid',
  'sandbox.example.net'
];

const STREET_NAMES = [
  'Oak', 'Maple', 'Cedar', 'MG', 'Park', 'Station', 'Lakeview', 'Brigade',
  'Birch', 'Market', 'Residency', 'Harbor', 'Hillside', 'Link', 'Bannerghatta', 'Pine'
];

const STREET_TYPES = ['Street', 'Avenue', 'Road', 'Lane', 'Boulevard', 'Drive'];

const CITIES = [
  'Springfield', 'Riverton', 'Fairview', 'Madison', 'Georgetown', 'Franklin', 'Clinton', 'Greenville'
];

const STATES = ['CA', 'TX', 'NY', 'WA', 'IL', 'MA', 'CO', 'GA'];

const PREFIXES = new Set(['mr', 'mrs', 'ms', 'miss', 'dr', 'prof', 'sir', 'madam']);
const SUFFIXES = new Set(['jr', 'sr', 'ii', 'iii', 'iv', 'phd', 'md', 'esq']);
const SUFFIX_CHOICES = ['Jr', 'Sr', 'II', 'III', 'IV', 'PhD', 'MD', 'Esq'];

interface DateParseResult {
  date: Date;
  format: string;
}

export class DeterministicEngine {
  constructor(
    private readonly salt: string,
    private readonly maxDateShiftDays: number = 365 * 3
  ) {}

  getSeed(value: string): number {
    const digest = crypto
      .createHmac('sha256', this.salt)
      .update(value)
      .digest();
    return digest.readUInt32BE(0);
  }

  private createRng(seedValue: string | number): () => number {
    let seed =
      typeof seedValue === 'number'
        ? seedValue >>> 0
        : this.getSeed(seedValue);

    return () => {
      seed = (seed + 0x6d2b79f5) >>> 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  private randInt(rng: () => number, min: number, max: number): number {
    return Math.floor(rng() * (max - min + 1)) + min;
  }

  private randChoice<T>(rng: () => number, items: readonly T[]): T {
    return items[Math.floor(rng() * items.length)];
  }

  maskAlnumPreserve(value: string): string {
    const rng = this.createRng(this.getSeed(value));
    const digits = '0123456789';
    const lower = 'abcdefghijklmnopqrstuvwxyz';
    const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

    let result = '';
    for (const ch of value) {
      if (ch >= '0' && ch <= '9') {
        result += digits[Math.floor(rng() * digits.length)];
      } else if (ch >= 'a' && ch <= 'z') {
        result += lower[Math.floor(rng() * lower.length)];
      } else if (ch >= 'A' && ch <= 'Z') {
        result += upper[Math.floor(rng() * upper.length)];
      } else {
        result += ch;
      }
    }
    return result;
  }

  maskEmail(original: string): string {
    const rng = this.createRng(this.getSeed(original.toLowerCase()));
    const first = this.randChoice(rng, FIRST_NAMES).toLowerCase();
    const last = this.randChoice(rng, LAST_NAMES).toLowerCase();
    const num = this.randInt(rng, 100, 9999);
    const domain = this.randChoice(rng, EMAIL_DOMAINS);
    return `${first}.${last}.${num}@${domain}`;
  }

  maskFirstName(original: string): string {
    const rng = this.createRng(this.getSeed(original.toLowerCase()));
    return this.randChoice(rng, FIRST_NAMES);
  }

  maskLastName(original: string): string {
    const rng = this.createRng(this.getSeed(original.toLowerCase()));
    return this.randChoice(rng, LAST_NAMES);
  }

  maskFullName(original: string): string {
    const parts = original.split(/(\s+)/);
    const nonSpaceIndexes = parts
      .map((p, idx) => ({ p, idx }))
      .filter(({ p }) => p.length > 0 && !/^\s+$/.test(p))
      .map(({ idx }) => idx);

    if (nonSpaceIndexes.length === 0) {
      return original;
    }

    const firstIdx = nonSpaceIndexes[0];
    const lastIdx = nonSpaceIndexes[nonSpaceIndexes.length - 1];

    for (const idx of nonSpaceIndexes) {
      const token = parts[idx];
      let start = 0;
      let end = token.length - 1;

      while (start <= end && !/[A-Za-z]/.test(token[start])) {
        start++;
      }
      while (end >= start && !/[A-Za-z]/.test(token[end])) {
        end--;
      }
      if (start > end) {
        continue;
      }

      const prefix = token.slice(0, start);
      const core = token.slice(start, end + 1);
      const suffix = token.slice(end + 1);
      const letterCount = (core.match(/[A-Za-z]/g) ?? []).length;
      const normalized = core.toLowerCase().replace(/\.+$/, '');

      let maskedCore: string;
      const rng = this.createRng(token.toLowerCase());

      if (letterCount === 1) {
        maskedCore = this.maskAlnumPreserve(core);
      } else if (idx === firstIdx && PREFIXES.has(normalized)) {
        maskedCore = this.randChoice(rng, ['Mr', 'Ms', 'Mx', 'Dr']);
      } else if (idx === lastIdx && SUFFIXES.has(normalized)) {
        maskedCore = this.randChoice(rng, SUFFIX_CHOICES);
      } else if (idx === firstIdx) {
        maskedCore = this.maskFirstName(core);
      } else {
        maskedCore = this.maskLastName(core);
      }

      parts[idx] = `${prefix}${maskedCore}${suffix}`;
    }

    return parts.join('');
  }

  maskAddress(original: string): string {
    const rng = this.createRng(this.getSeed(original.toLowerCase()));
    const houseNo = this.randInt(rng, 10, 999);
    const street = this.randChoice(rng, STREET_NAMES);
    const suffix = this.randChoice(rng, STREET_TYPES);
    const hasComma = original.includes(',');
    if (hasComma) {
      const city = this.randChoice(rng, CITIES);
      return `${houseNo} ${street} ${suffix}, ${city}`;
    }
    return `${houseNo} ${street} ${suffix}`;
  }

  maskCityState(original: string): string {
    const rng = this.createRng(this.getSeed(original.toLowerCase()));
    const city = this.randChoice(rng, CITIES);
    if (original.includes(',')) {
      const state = this.randChoice(rng, STATES);
      return `${city}, ${state}`;
    }
    return city;
  }

  maskPhone(original: string): string {
    const rng = this.createRng(this.getSeed(original));
    const digits = '0123456789';
    let out = '';
    for (const ch of original) {
      if (ch >= '0' && ch <= '9') {
        out += digits[Math.floor(rng() * digits.length)];
      } else {
        out += ch;
      }
    }
    return out;
  }

  maskSsn(original: string): string {
    return this.maskPhone(original);
  }

  maskIpAddress(original: string): string {
    const rng = this.createRng(this.getSeed(original));
    return `198.51.100.${this.randInt(rng, 1, 254)}`;
  }

  private computeLuhnCheckDigit(digitsWithoutCheck: number[]): number {
    let total = 0;
    const parity = (digitsWithoutCheck.length + 1) % 2;
    for (let i = 0; i < digitsWithoutCheck.length; i++) {
      let d = digitsWithoutCheck[i];
      if (i % 2 === parity) {
        d *= 2;
        if (d > 9) {
          d -= 9;
        }
      }
      total += d;
    }
    return (10 - (total % 10)) % 10;
  }

  maskCreditCard(original: string): string {
    const digitPositions: number[] = [];
    for (let i = 0; i < original.length; i++) {
      if (original[i] >= '0' && original[i] <= '9') {
        digitPositions.push(i);
      }
    }
    if (digitPositions.length === 0) {
      return original;
    }
    if (digitPositions.length === 1) {
      return this.maskAlnumPreserve(original);
    }

    const rng = this.createRng(this.getSeed(original));
    const count = digitPositions.length;
    const bodyDigits: number[] = [];
    for (let i = 0; i < count - 1; i++) {
      bodyDigits.push(this.randInt(rng, 0, 9));
    }
    const checkDigit = this.computeLuhnCheckDigit(bodyDigits);
    const allDigits = [...bodyDigits, checkDigit];

    const chars = original.split('');
    for (let i = 0; i < digitPositions.length; i++) {
      chars[digitPositions[i]] = String(allDigits[i]);
    }
    return chars.join('');
  }

  private parseKnownDate(value: string): DateParseResult | null {
    const trimmed = value.trim();
    const patterns: Array<{ regex: RegExp; format: string; order: 'YMD' | 'MDY' | 'DMY' }> = [
      { regex: /^(\d{4})-(\d{2})-(\d{2})$/, format: 'YYYY-MM-DD', order: 'YMD' },
      { regex: /^(\d{4})\/(\d{2})\/(\d{2})$/, format: 'YYYY/MM/DD', order: 'YMD' },
      { regex: /^(\d{2})\/(\d{2})\/(\d{4})$/, format: 'MM/DD/YYYY', order: 'MDY' },
      { regex: /^(\d{2})-(\d{2})-(\d{4})$/, format: 'MM-DD-YYYY', order: 'MDY' },
      { regex: /^(\d{2})\/(\d{2})\/(\d{4})$/, format: 'DD/MM/YYYY', order: 'DMY' },
      { regex: /^(\d{2})-(\d{2})-(\d{4})$/, format: 'DD-MM-YYYY', order: 'DMY' }
    ];

    for (const p of patterns) {
      const m = trimmed.match(p.regex);
      if (!m) {
        continue;
      }
      let year: number;
      let month: number;
      let day: number;

      if (p.order === 'YMD') {
        year = Number(m[1]);
        month = Number(m[2]);
        day = Number(m[3]);
      } else if (p.order === 'MDY') {
        month = Number(m[1]);
        day = Number(m[2]);
        year = Number(m[3]);
      } else {
        day = Number(m[1]);
        month = Number(m[2]);
        year = Number(m[3]);
      }

      const d = new Date(Date.UTC(year, month - 1, day));
      if (
        d.getUTCFullYear() === year &&
        d.getUTCMonth() === month - 1 &&
        d.getUTCDate() === day
      ) {
        return { date: d, format: p.format };
      }
    }
    return null;
  }

  private formatDate(d: Date, format: string): string {
    const yyyy = String(d.getUTCFullYear()).padStart(4, '0');
    const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
    const dd = String(d.getUTCDate()).padStart(2, '0');

    switch (format) {
      case 'YYYY-MM-DD':
        return `${yyyy}-${mm}-${dd}`;
      case 'YYYY/MM/DD':
        return `${yyyy}/${mm}/${dd}`;
      case 'MM/DD/YYYY':
        return `${mm}/${dd}/${yyyy}`;
      case 'MM-DD-YYYY':
        return `${mm}-${dd}-${yyyy}`;
      case 'DD/MM/YYYY':
        return `${dd}/${mm}/${yyyy}`;
      case 'DD-MM-YYYY':
        return `${dd}-${mm}-${yyyy}`;
      default:
        return `${yyyy}-${mm}-${dd}`;
    }
  }

  maskDate(original: string, mode: 'generic' | 'dob' | 'dod' = 'generic'): string {
    const parsed = this.parseKnownDate(original);
    if (!parsed) {
      return original;
    }

    const rng = this.createRng(this.getSeed(original.trim()));
    let deltaDays = 0;

    if (mode === 'dob') {
      deltaDays = this.randInt(rng, 0, this.maxDateShiftDays);
    } else if (mode === 'dod') {
      deltaDays = -this.randInt(rng, 0, this.maxDateShiftDays);
    } else {
      deltaDays = this.randInt(rng, -this.maxDateShiftDays, this.maxDateShiftDays);
    }

    const shifted = new Date(parsed.date.getTime() + deltaDays * 86_400_000);
    return this.formatDate(shifted, parsed.format);
  }
}