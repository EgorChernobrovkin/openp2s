/**
 * Token cache sealed with systemd-creds.
 *
 * For a service account with no desktop session, and so no Secret Service to
 * hold the refresh token. `systemd-creds --user` encrypts with a key bound to
 * this user and to the host, so a copied file decrypts nowhere else, and on
 * this machine only as this user.
 *
 * The plaintext never touches the disk: it reaches systemd-creds on stdin and
 * comes back on stdout. Neither appears in argv, where /proc publishes it, or
 * in an error, where a log would keep it.
 *
 * A plaintext cache left by FileTokenCacheStore is sealed the first time it is
 * read, then deleted, so switching backends does not mean signing in again.
 */

import { accessSync, constants } from 'node:fs';
import { chmod, mkdir, readdir, rename, stat, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { OpenP2SError, redact } from '../../errors.ts';
import type { CommandResult, CommandRunner } from '../../platform/exec.ts';
import { FileTokenCacheStore } from './fileStore.ts';
import type { TokenCacheStore } from './store.ts';

const SUFFIX = '.cred';

/**
 * Sealing may go through a TPM, which can be slow; a timeout here fails a
 * sign-in that had already succeeded, so leave more room than the default.
 */
const TIMEOUT_MS = 30_000;

/**
 * Where Ubuntu and Debian install it. An absolute path keeps a directory early
 * on a service's PATH from being handed the refresh token; PATH is only a
 * fallback for systems that put it elsewhere.
 */
const DEFAULT_EXECUTABLE = '/usr/bin/systemd-creds';

function defaultExecutable(): string {
  try {
    accessSync(DEFAULT_EXECUTABLE, constants.X_OK);
    return DEFAULT_EXECUTABLE;
  } catch {
    return 'systemd-creds';
  }
}

export interface SystemdCredsTokenCacheOptions {
  readonly directory: string;
  readonly runner: CommandRunner;
  /** Path or name of systemd-creds. Injectable for tests. */
  readonly executable?: string;
}

export class SystemdCredsTokenCacheStore implements TokenCacheStore {
  private readonly directory: string;
  private readonly runner: CommandRunner;
  private readonly executable: string;
  /** Read only to migrate, and with its permission checks intact. */
  private readonly plaintext: FileTokenCacheStore;

  constructor(options: SystemdCredsTokenCacheOptions) {
    this.directory = options.directory;
    this.runner = options.runner;
    this.executable = options.executable ?? defaultExecutable();
    this.plaintext = new FileTokenCacheStore({ directory: options.directory });
  }

  private path(key: string): string {
    // The same rule as the file store: this value becomes a path and a
    // credential name, so verify rather than trust.
    if (!/^[a-f0-9]{8,64}$/.test(key)) {
      throw new OpenP2SError(`refusing to use malformed cache key: ${key}`);
    }
    return join(this.directory, `${key}${SUFFIX}`);
  }

  /**
   * Embedded in the sealed file and checked on decryption, so a credential
   * renamed onto another key's file is refused rather than served for it.
   */
  private credentialName(key: string): string {
    return `--name=openp2s-${key}`;
  }

  private async ensureDirectory(): Promise<void> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    await chmod(this.directory, 0o700);
  }

  /**
   * Run systemd-creds, keeping its output out of any error.
   *
   * stdout is the decrypted cache, so a failure reports the exit status and
   * stderr only - and stderr is redacted too, in case it ever echoes input.
   */
  private async credsCommand(
    action: string,
    args: readonly string[],
    input?: string,
  ): Promise<CommandResult> {
    let result: CommandResult;
    try {
      result = await this.runner.run(this.executable, ['--user', ...args], {
        timeoutMs: TIMEOUT_MS,
        ...(input !== undefined ? { input } : {}),
      });
    } catch (error) {
      throw new OpenP2SError(`could not ${action} the token cache with systemd-creds`, {
        cause: error,
        ...(error instanceof OpenP2SError && error.hint ? { hint: redact(error.hint) } : {}),
      });
    }

    if (result.code !== 0) {
      const how = result.signal
        ? `was terminated by ${result.signal}`
        : `exited with code ${result.code}`;
      const stderr = redact(result.stderr.trim());
      throw new OpenP2SError(
        `could not ${action} the token cache: systemd-creds ${how}` + (stderr ? `: ${stderr}` : ''),
        {
          hint: 'Check `systemd-creds --user list` works as this user, or unset OPENP2S_TOKEN_STORE.',
        },
      );
    }
    return result;
  }

  async load(key: string): Promise<string | undefined> {
    const path = this.path(key);

    let stats;
    try {
      stats = await stat(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return await this.migrate(key);
      throw new OpenP2SError('could not read the token cache', { cause: error });
    }

    // Sealed, but held to the same rule as the plaintext cache: a file other
    // users can reach is not one this user's session should go on trusting.
    if (stats.mode & (constants.S_IRWXG | constants.S_IRWXO)) {
      await unlink(path).catch(() => undefined);
      throw new OpenP2SError(
        `token cache ${path} was accessible to other users; it has been deleted`,
        { hint: 'Sign in again with: openp2s auth login <profile>' },
      );
    }

    const result = await this.credsCommand('decrypt', [
      'decrypt',
      this.credentialName(key),
      path,
      '-',
    ]);
    return result.stdout;
  }

  /** Seal a plaintext cache left by the file store, then remove it. */
  private async migrate(key: string): Promise<string | undefined> {
    const legacy = await this.plaintext.load(key);
    if (legacy === undefined) return undefined;

    // Sealed before the plaintext goes: if sealing fails, the session is still
    // there for the next attempt rather than lost.
    await this.save(key, legacy);
    await this.plaintext.delete(key);
    return legacy;
  }

  async save(key: string, value: string): Promise<void> {
    await this.ensureDirectory();

    const path = this.path(key);
    // Same directory, so the rename is atomic; pid-suffixed so two concurrent
    // connects cannot clobber each other's temporary file.
    const temporary = `${path}.${process.pid}.tmp`;

    try {
      await this.credsCommand(
        'encrypt',
        ['encrypt', this.credentialName(key), '-', temporary],
        value,
      );
      await chmod(temporary, 0o600);
      await rename(temporary, path);
    } catch (error) {
      await unlink(temporary).catch(() => undefined);
      if (error instanceof OpenP2SError) throw error;
      throw new OpenP2SError('could not write the token cache', { cause: error });
    }
  }

  async delete(key: string): Promise<void> {
    try {
      await unlink(this.path(key));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw new OpenP2SError('could not delete the token cache', { cause: error });
      }
    }
    // A plaintext copy is the same session, and the more exposed of the two.
    await this.plaintext.delete(key);
  }

  async list(): Promise<string[]> {
    let entries: string[];
    try {
      entries = await readdir(this.directory);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw new OpenP2SError('could not list the token cache', { cause: error });
    }
    const sealed = entries
      .filter((entry) => entry.endsWith(SUFFIX))
      .map((entry) => entry.slice(0, -SUFFIX.length));
    return [...new Set([...sealed, ...(await this.plaintext.list())])];
  }
}
