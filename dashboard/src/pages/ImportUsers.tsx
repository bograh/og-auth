import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { adminApi, errorMessage } from "../api";
import { Button, Dialog, ErrorNote, Table, cell } from "../ui";

interface UserImport {
  id: string;
  status: "queued" | "running" | "succeeded" | "failed";
  total: number;
  processed: number;
  created: number;
  skipped: number;
  failed: number;
  errors?: { index: number; email?: string; message: string }[];
}

/**
 * Uploads a CSV of users and follows the background import (USR-7). The
 * server checks the file's shape at once and imports the rows in a job.
 */
export function ImportUsersButton() {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [id, setId] = useState<string | null>(null);

  const start = useMutation({
    mutationFn: (f: File) => api<UserImport>("/user-imports", { file: { data: f, type: "text/csv" } }),
    onSuccess: (r) => setId(r.id),
  });
  const progress = useQuery({
    queryKey: ["user-import", id],
    queryFn: () => api<UserImport>(`/user-imports/${id ?? ""}`),
    enabled: id !== null,
    refetchInterval: (q) => (q.state.data && (q.state.data.status === "succeeded" || q.state.data.status === "failed") ? false : 1000),
  });
  const imp = progress.data;
  const done = imp?.status === "succeeded" || imp?.status === "failed";
  useEffect(() => {
    if (done) void qc.invalidateQueries({ queryKey: ["users"] });
  }, [done, qc]);

  const close = () => {
    setOpen(false);
    setFile(null);
    setId(null);
    start.reset();
  };

  return (
    <>
      <Button onClick={() => setOpen(true)}>Import</Button>
      <Dialog title="Import users" open={open} onClose={close}>
        {id === null ? (
          <form className="flex flex-col gap-4 text-sm" onSubmit={(e) => { e.preventDefault(); if (file) start.mutate(file); }}>
            <p className="text-slate-600">
              A CSV file with a header row and an <code>email</code> column, up to 100,000 users. Optional columns:{" "}
              <code>email_verified</code>, <code>display_name</code>, <code>phone</code>, <code>locale</code>, <code>created_at</code>,{" "}
              <code>password_algorithm</code> with <code>password_hash</code>, and the three metadata columns as JSON. Existing addresses
              are skipped.
            </p>
            <div className="flex flex-col gap-1">
              <label htmlFor="import-file" className="font-medium">CSV file</label>
              <input id="import-file" type="file" accept=".csv,text/csv" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            </div>
            <ErrorNote>{start.isError && errorMessage(start.error)}</ErrorNote>
            <div className="flex justify-end gap-2">
              <Button onClick={close}>Cancel</Button>
              <Button type="submit" variant="primary" disabled={!file || start.isPending}>
                Start import
              </Button>
            </div>
          </form>
        ) : (
          <div className="flex flex-col gap-4 text-sm">
            {imp ? (
              <>
                <p role="status">
                  {done ? (imp.status === "failed" ? "The import stopped. Rows imported so far are kept." : "Import finished.") : `Importing… ${imp.processed} of ${imp.total}`}
                </p>
                <progress className="w-full" max={imp.total} value={imp.processed} aria-label="Import progress" />
                <dl className="grid grid-cols-3 gap-2">
                  <div><dt className="text-slate-500">Created</dt><dd className="text-lg font-semibold">{imp.created}</dd></div>
                  <div><dt className="text-slate-500">Already existed</dt><dd className="text-lg font-semibold">{imp.skipped}</dd></div>
                  <div><dt className="text-slate-500">Failed</dt><dd className="text-lg font-semibold">{imp.failed}</dd></div>
                </dl>
                {imp.errors && imp.errors.length > 0 && (
                  <div className="max-h-64 overflow-y-auto">
                    <Table label="Rows that failed" head={["Row", "Email", "Problem"]}>
                      {imp.errors.map((e) => (
                        <tr key={e.index}>
                          <td className={cell}>{e.index + 1}</td>
                          <td className={cell}>{e.email ?? "—"}</td>
                          <td className={cell}>{e.message}</td>
                        </tr>
                      ))}
                    </Table>
                  </div>
                )}
              </>
            ) : (
              <ErrorNote>{progress.isError ? errorMessage(progress.error) : null}</ErrorNote>
            )}
            <div className="flex justify-end">
              <Button variant="primary" onClick={close}>{done ? "Done" : "Close (it carries on)"}</Button>
            </div>
          </div>
        )}
      </Dialog>
    </>
  );
}
