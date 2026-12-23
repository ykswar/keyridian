import { useEffect, useRef, useState } from 'react';
import type { DragEvent } from 'react';
import { ApiError, useApi } from './api.ts';
import { bytes, when } from './format.ts';
import { Problem } from './ui.tsx';

interface Upload {
  id: number;
  file: File;
  /** Where it goes. It stays the same when the person opens another folder meanwhile. */
  folder: string;
  replace: boolean;
  state: 'waiting' | 'sending' | 'exists' | 'done' | 'failed';
  sent: number;
  note: string;
}

/** Sends one file. `fetch` cannot tell how far an upload is, so this uses the older way. */
function send(url: string, file: File, onProgress: (sent: number) => void, onStart: (stop: () => void) => void): Promise<void> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', url);
    xhr.setRequestHeader('x-keyridian', '1');
    xhr.setRequestHeader('content-type', 'application/octet-stream');
    xhr.responseType = 'json';
    xhr.upload.onprogress = (e) => onProgress(e.loaded);
    xhr.onload = () => (xhr.status < 300 ? resolve() : reject(new ApiError(xhr.response?.code ?? 'error', xhr.response?.message ?? 'Something went wrong.')));
    xhr.onerror = () => reject(new ApiError('offline', 'The upload was broken off.'));
    xhr.onabort = () => reject(new ApiError('stopped', 'You stopped this upload.'));
    onStart(() => xhr.abort());
    xhr.send(new Blob([file], { type: 'application/octet-stream' }));
  });
}

/** Files that were dropped, without the folders among them: a browser cannot send those as one file. */
export function dropped(e: DragEvent): { files: File[]; folders: number } {
  const items = [...e.dataTransfer.items].filter((i) => i.kind === 'file');
  const files = items.filter((i) => !i.webkitGetAsEntry()?.isDirectory).map((i) => i.getAsFile()).filter((f) => f !== null);
  return { files, folders: items.length - files.length };
}

const join = (folder: string, name: string) => `${folder.replace(/\/$/, '')}/${name}`;

/** Moves files between the computer of the person and the server of their session. */
export function Files({ sessionId, drive, open, locked, add, onClose }: {
  sessionId: string;
  /** The files are in a drive that the desktop shows, instead of on the server itself. */
  drive: boolean;
  open: boolean;
  locked: boolean;
  /** Files that were dropped on the screen. */
  add: { files: File[]; folders: number } | null;
  onClose: () => void;
}) {
  const [folder, setFolder] = useState('');
  const base = `/sessions/${sessionId}/files`;
  // On a desktop, files appear while someone copies them into the drive.
  const { data, error, reload } = useApi(open && !locked ? `${base}?${new URLSearchParams({ path: folder })}` : null, drive ? 3000 : 0);
  const [uploads, setUploads] = useState<Upload[]>([]);
  const [note, setNote] = useState('');
  const picker = useRef<HTMLInputElement>(null);
  const next = useRef(1);
  const stop = useRef<() => void>(() => {});
  const here: string = data?.path ?? folder;
  const change = (id: number, update: Partial<Upload>) => setUploads((all) => all.map((u) => (u.id === id ? { ...u, ...update } : u)));

  const enqueue = (files: File[]) => {
    const names = new Set(data?.entries.filter((e: any) => !e.folder).map((e: any) => e.name));
    const max = (data?.maxMb ?? Infinity) * 1024 * 1024;
    setUploads((all) => [
      ...files.toReversed().map((file): Upload => {
        const large = file.size > max;
        return { id: next.current++, file, folder: here, replace: false, sent: 0, state: large ? 'failed' : names.has(file.name) ? 'exists' : 'waiting', note: large ? `Larger than ${data!.maxMb.toLocaleString()} MB, which is the limit` : '' };
      }),
      ...all,
    ]);
  };
  useEffect(() => {
    if (!add) return;
    setNote(add.folders ? 'Folders cannot be uploaded. Put the folder in a zip file first.' : '');
    enqueue(add.files);
  }, [add]);

  // One after the other, in the order in which they were chosen. The newest is on top.
  const sending = uploads.some((u) => u.state === 'sending');
  const waiting = uploads.findLast((u) => u.state === 'waiting');
  useEffect(() => {
    if (sending || !waiting || locked) return;
    const { id, file, folder: to, replace } = waiting;
    change(id, { state: 'sending', sent: 0 });
    send(`/api${base}/content?${new URLSearchParams({ folder: to, name: file.name, replace: replace ? '1' : '0' })}`, file, (sent) => change(id, { sent }), (abort) => (stop.current = abort))
      .then(() => change(id, { state: 'done' }), (e: ApiError) => change(id, e.code === 'exists' ? { state: 'exists' } : { state: 'failed', note: e.message }))
      .finally(() => void reload());
  }, [sending, waiting, locked]);
  useEffect(() => () => stop.current(), []);

  if (!open) return null;
  const parent = here.replace(/\/[^/]*\/?$/, '') || '/';
  return (
    <aside className="files" aria-label="Files" onKeyDown={(e) => e.key === 'Escape' && onClose()}>
      <div className="row between"><h2>Files</h2><button className="btn sm" onClick={onClose}>Close</button></div>
      <p className="small soft">{drive
        ? 'In Windows, open This PC. The drive "Files on Keyridian" shows what you upload here, and what you copy into it can be downloaded here. The drive is emptied when the session ends.'
        : 'Files on the server, with the rights of the account you are using.'} Every upload and download is logged.</p>
      <div className="row">
        <button className="btn primary" disabled={locked || !data} onClick={() => picker.current?.click()}>Upload files</button>
        <span className="tiny muted">or drop them on the screen</span>
        <input ref={picker} type="file" multiple hidden aria-label="Files to upload" onChange={(e) => { setNote(''); enqueue([...(e.target.files ?? [])]); e.target.value = ''; }} />
      </div>
      <Problem>{note}</Problem>
      {uploads.length > 0 && (
        <ul className="uploads" aria-label="Uploads">
          {uploads.map((u) => (
            <li key={u.id}>
              <div className="row between"><span className="file-name">{u.file.name}</span>
                {u.state === 'sending' ? <button className="link" onClick={() => stop.current()}>Stop</button>
                  : u.state !== 'exists' && <button className="link" onClick={() => setUploads((all) => all.filter((x) => x.id !== u.id))}>{u.state === 'waiting' ? 'Cancel' : 'Clear'}</button>}
              </div>
              {u.state === 'sending' && <progress aria-label={`Upload of ${u.file.name}`} max={u.file.size || 1} value={u.sent} />}
              {u.state === 'exists'
                ? <div className="small warn" role="alert">This name is already in use there. <button className="link" onClick={() => change(u.id, { state: 'waiting', replace: true })}>Replace</button>{' '}<button className="link" onClick={() => setUploads((all) => all.filter((x) => x.id !== u.id))}>Skip</button></div>
                : <div className={`tiny ${u.state === 'failed' ? 'bad' : 'muted'}`} role={u.state === 'failed' ? 'alert' : undefined}>{{ waiting: 'Waiting', sending: `${bytes(u.sent)} of ${bytes(u.file.size)}`, done: `Uploaded to ${u.folder || 'the start folder'}`, failed: u.note }[u.state]}</div>}
            </li>
          ))}
        </ul>
      )}
      <div className="row" style={{ flexWrap: 'nowrap' }}>
        <button className="btn sm" disabled={!data || here === '/'} onClick={() => setFolder(parent)}>Up</button>
        <span className="mono small file-name" style={{ marginRight: 'auto' }}>{here || '…'}</span>
        <button className="btn sm" onClick={() => void reload()}>Refresh</button>
      </div>
      {locked ? <p className="muted">Files stay where they are while this session is locked.</p> : <Problem>{error}</Problem>}
      {error && folder && <button className="link" style={{ alignSelf: 'flex-start' }} onClick={() => setFolder('')}>Back to the start folder</button>}
      {data && !locked && (
        <ul className="listing" aria-label="Folder">
          {data.entries.map((e: any) => (
            <li key={e.name}>
              {e.folder ? <button className="link file-name" onClick={() => setFolder(join(here, e.name))}>{e.name}/</button> : <span className="file-name">{e.name}<span className="tiny muted">{bytes(e.size)}, {when(e.at)}</span></span>}
              {!e.folder && (e.size > data.maxMb * 1024 * 1024 ? <span className="tiny muted">Too large</span> : <a className="link" href={`/api${base}/content?${new URLSearchParams({ path: join(here, e.name) })}`} download={e.name} aria-label={`Download ${e.name}`}>Download</a>)}
            </li>
          ))}
          {!data.entries.length && <li className="muted">This folder is empty.</li>}
          {data.more && <li className="muted">Only the first 2,000 are shown.</li>}
        </ul>
      )}
    </aside>
  );
}
