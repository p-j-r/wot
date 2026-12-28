// Minimal self-contained ambient declarations for offline TypeScript checking of VSCodium / VS Code
// SCM extension APIs and Node.js built-ins without external `@types/*` npm dependencies.

declare module "vscode" {
  export interface Disposable {
    dispose(): unknown;
  }

  export class Uri {
    readonly scheme: string;
    readonly authority: string;
    readonly path: string;
    readonly query: string;
    readonly fragment: string;
    readonly fsPath: string;
    static file(path: string): Uri;
    static parse(value: string, strict?: boolean): Uri;
    with(change: {
      scheme?: string;
      authority?: string;
      path?: string;
      query?: string;
      fragment?: string;
    }): Uri;
    toString(skipEncoding?: boolean): string;
  }

  export class Position {
    readonly line: number;
    readonly character: number;
    constructor(line: number, character: number);
  }

  export class Range {
    readonly start: Position;
    readonly end: Position;
    constructor(start: Position, end: Position);
    constructor(
      startLine: number,
      startCharacter: number,
      endLine: number,
      endCharacter: number
    );
  }

  export class Selection extends Range {
    readonly anchor: Position;
    readonly active: Position;
  }

  export class ThemeColor {
    constructor(id: string);
  }

  export enum DiagnosticSeverity {
    Error = 0,
    Warning = 1,
    Information = 2,
    Hint = 3,
  }

  export class Diagnostic {
    range: Range;
    message: string;
    severity: DiagnosticSeverity;
    source?: string;
    code?: string | number;
    constructor(range: Range, message: string, severity?: DiagnosticSeverity);
  }

  export interface DiagnosticCollection extends Disposable {
    readonly name: string;
    set(uri: Uri, diagnostics: readonly Diagnostic[] | undefined): void;
    delete(uri: Uri): void;
    clear(): void;
  }

  export type Event<T> = (
    listener: (e: T) => unknown,
    thisArgs?: unknown,
    disposables?: Disposable[]
  ) => Disposable;

  export class EventEmitter<T> implements Disposable {
    readonly event: Event<T>;
    fire(data: T): void;
    dispose(): void;
  }

  export interface CancellationToken {
    readonly isCancellationRequested: boolean;
    readonly onCancellationRequested: Event<unknown>;
  }

  export interface Command {
    title: string;
    command: string;
    tooltip?: string;
    arguments?: unknown[];
  }

  export interface SourceControlResourceDecorations {
    strikeThrough?: boolean;
    faded?: boolean;
    tooltip?: string;
  }

  export interface SourceControlResourceState {
    readonly resourceUri: Uri;
    command?: Command;
    decorations?: SourceControlResourceDecorations;
    contextValue?: string;
  }

  export interface SourceControlResourceGroup extends Disposable {
    readonly id: string;
    label: string;
    hideWhenEmpty?: boolean;
    resourceStates: SourceControlResourceState[];
  }

  export interface QuickDiffProvider {
    provideOriginalResource?(
      uri: Uri,
      token?: CancellationToken
    ): Uri | undefined | Thenable<Uri | undefined>;
  }

  export interface SourceControlInputBox {
    value: string;
    placeholder: string;
  }

  export interface SourceControl extends Disposable {
    readonly id: string;
    readonly label: string;
    readonly rootUri: Uri | undefined;
    readonly inputBox: SourceControlInputBox;
    count?: number;
    quickDiffProvider?: QuickDiffProvider;
    statusBarCommands?: Command[];
    acceptInputCommand?: Command;
    createResourceGroup(id: string, label: string): SourceControlResourceGroup;
  }

  export interface TextDocument {
    readonly uri: Uri;
    readonly fileName: string;
    readonly lineCount: number;
    readonly isDirty: boolean;
    getText(range?: Range): string;
    lineAt(line: number): { readonly text: string; readonly range: Range };
    save?(): Thenable<boolean>;
  }

  export interface TextEditorDecorationType extends Disposable {
    readonly key: string;
  }

  export interface DecorationOptions {
    range: Range;
    hoverMessage?: string;
    renderOptions?: {
      after?: {
        contentText?: string;
        color?: string | ThemeColor;
        margin?: string;
        fontStyle?: string;
      };
    };
  }

  export interface TextEditor {
    readonly document: TextDocument;
    selection: Selection;
    setDecorations(
      decorationType: TextEditorDecorationType,
      rangesOrOptions: readonly Range[] | readonly DecorationOptions[]
    ): void;
  }

  export interface TextEditorSelectionChangeEvent {
    readonly textEditor: TextEditor;
    readonly selections: readonly Selection[];
  }

  export enum StatusBarAlignment {
    Left = 1,
    Right = 2,
  }

  export interface StatusBarItem extends Disposable {
    text: string;
    tooltip?: string;
    command?: string | Command;
    show(): void;
    hide(): void;
  }

  export interface WorkspaceFolder {
    readonly uri: Uri;
    readonly name: string;
    readonly index: number;
  }

  export interface WorkspaceConfiguration {
    get<T>(section: string): T | undefined;
    get<T>(section: string, defaultValue: T): T;
  }

  export interface FileSystemWatcher extends Disposable {
    readonly onDidCreate: Event<Uri>;
    readonly onDidChange: Event<Uri>;
    readonly onDidDelete: Event<Uri>;
  }

  export interface TextDocumentContentProvider {
    onDidChange?: Event<Uri>;
    provideTextDocumentContent(
      uri: Uri,
      token: CancellationToken
    ): string | Thenable<string>;
  }

  export interface ExtensionContext {
    readonly subscriptions: Disposable[];
    readonly extensionPath: string;
  }

  export namespace scm {
    export function createSourceControl(
      id: string,
      label: string,
      rootUri?: Uri
    ): SourceControl;
  }

  export namespace workspace {
    export const workspaceFolders: readonly WorkspaceFolder[] | undefined;
    export const textDocuments: readonly TextDocument[];
    export function getConfiguration(
      section?: string,
      scope?: Uri
    ): WorkspaceConfiguration;
    export function registerTextDocumentContentProvider(
      scheme: string,
      provider: TextDocumentContentProvider
    ): Disposable;
    export function createFileSystemWatcher(
      globPattern: string
    ): FileSystemWatcher;
    export function openTextDocument(uri: Uri): Thenable<TextDocument>;
    export const onDidSaveTextDocument: Event<TextDocument>;
    export const onDidChangeConfiguration: Event<{
      affectsConfiguration(section: string): boolean;
    }>;
  }

  export namespace window {
    export const activeTextEditor: TextEditor | undefined;
    export const onDidChangeActiveTextEditor: Event<TextEditor | undefined>;
    export const onDidChangeTextEditorSelection: Event<TextEditorSelectionChangeEvent>;
    export function createStatusBarItem(
      alignment?: StatusBarAlignment,
      priority?: number
    ): StatusBarItem;
    export function createTextEditorDecorationType(options: {
      after?: {
        color?: string | ThemeColor;
        margin?: string;
        fontStyle?: string;
      };
      isWholeLine?: boolean;
    }): TextEditorDecorationType;
    export function showInformationMessage(
      message: string,
      ...items: string[]
    ): Thenable<string | undefined>;
    export function showWarningMessage(
      message: string,
      ...items: string[]
    ): Thenable<string | undefined>;
    export function showErrorMessage(
      message: string,
      ...items: string[]
    ): Thenable<string | undefined>;
    export function showInputBox(options?: {
      prompt?: string;
      placeHolder?: string;
      value?: string;
    }): Thenable<string | undefined>;
    export function showTextDocument(
      docOrUri: TextDocument | Uri
    ): Thenable<TextEditor>;
  }

  export namespace commands {
    export function registerCommand(
      command: string,
      callback: (...args: unknown[]) => unknown
    ): Disposable;
    export function executeCommand<T = unknown>(
      command: string,
      ...rest: unknown[]
    ): Thenable<T>;
  }

  export namespace languages {
    export function createDiagnosticCollection(
      name?: string
    ): DiagnosticCollection;
  }

  export interface VscodeModule {
    readonly Uri: typeof Uri;
    readonly Position: typeof Position;
    readonly Range: typeof Range;
    readonly Selection: typeof Selection;
    readonly ThemeColor: typeof ThemeColor;
    readonly DiagnosticSeverity: typeof DiagnosticSeverity;
    readonly Diagnostic: typeof Diagnostic;
    readonly EventEmitter: typeof EventEmitter;
    readonly StatusBarAlignment: typeof StatusBarAlignment;
    readonly scm: typeof scm;
    readonly workspace: typeof workspace;
    readonly window: typeof window;
    readonly commands: typeof commands;
    readonly languages: typeof languages;
  }
}

declare interface Buffer extends Uint8Array {
  writeUInt32BE(value: number, offset?: number): number;
  readUInt32BE(offset?: number): number;
  toString(encoding?: string, start?: number, end?: number): string;
  subarray(start?: number, end?: number): Buffer;
}

declare var Buffer: {
  alloc(size: number): Buffer;
  from(data: string, encoding?: string): Buffer;
  from(data: Uint8Array | readonly number[]): Buffer;
  concat(list: readonly Uint8Array[], totalLength?: number): Buffer;
  byteLength(string: string, encoding?: string): number;
};

declare var process: {
  readonly platform: string;
  readonly env: Record<string, string | undefined>;
  cwd(): string;
  getuid?(): number;
};

declare function require(id: string): unknown;
declare function setInterval(
  callback: () => void,
  ms: number
): ReturnType<typeof setTimeout>;
declare function clearInterval(handle: ReturnType<typeof setTimeout>): void;
declare function setTimeout(callback: () => void, ms: number): { unref?(): void };
declare function clearTimeout(handle: ReturnType<typeof setTimeout>): void;

declare module "node:net" {
  export interface Socket {
    on(event: "connect", listener: () => void): this;
    on(event: "data", listener: (chunk: Buffer) => void): this;
    on(event: "error", listener: (err: Error) => void): this;
    on(event: "close", listener: () => void): this;
    write(data: Uint8Array | string, cb?: (err?: Error | null) => void): boolean;
    end(): this;
    destroy(): this;
    setTimeout(ms: number, cb?: () => void): this;
  }
  export function createConnection(path: string): Socket;
  const netDefault: {
    createConnection: typeof createConnection;
  };
  export default netDefault;
}

declare module "node:fs" {
  export interface StatsLike {
    isSymbolicLink(): boolean;
    isDirectory(): boolean;
    isFile(): boolean;
  }
  export function existsSync(path: string): boolean;
  export function readFileSync(path: string, encoding: "utf8"): string;
  export function lstatSync(path: string): StatsLike;
  export function realpathSync(path: string): string;
  const fsDefault: {
    existsSync: typeof existsSync;
    readFileSync: typeof readFileSync;
    lstatSync: typeof lstatSync;
    realpathSync: typeof realpathSync;
  };
  export default fsDefault;
}

declare module "node:path" {
  export const sep: string;
  export namespace posix {
    export const sep: string;
    export function join(...paths: string[]): string;
    export function dirname(p: string): string;
    export function relative(from: string, to: string): string;
    export function resolve(...paths: string[]): string;
    export function basename(p: string): string;
    export function isAbsolute(p: string): boolean;
  }
  export namespace win32 {
    export const sep: string;
    export function join(...paths: string[]): string;
    export function dirname(p: string): string;
    export function relative(from: string, to: string): string;
    export function resolve(...paths: string[]): string;
    export function basename(p: string): string;
    export function isAbsolute(p: string): boolean;
  }
  export function join(...paths: string[]): string;
  export function dirname(p: string): string;
  export function relative(from: string, to: string): string;
  export function resolve(...paths: string[]): string;
  export function basename(p: string): string;
  export function isAbsolute(p: string): boolean;
  const pathDefault: {
    sep: string;
    posix: typeof posix;
    win32: typeof win32;
    join: typeof join;
    dirname: typeof dirname;
    relative: typeof relative;
    resolve: typeof resolve;
    basename: typeof basename;
    isAbsolute: typeof isAbsolute;
  };
  export default pathDefault;
}

declare module "node:os" {
  export function homedir(): string;
  export function tmpdir(): string;
  export function userInfo(): { username: string; uid?: number };
  const osDefault: {
    homedir: typeof homedir;
    tmpdir: typeof tmpdir;
    userInfo: typeof userInfo;
  };
  export default osDefault;
}

declare module "node:crypto" {
  export function randomUUID(): string;
  const cryptoDefault: {
    randomUUID: typeof randomUUID;
  };
  export default cryptoDefault;
}
