import { useMemo, useEffect, useState } from "react";
import { useAuth } from "@/contexts/AuthContext";
import { supabase } from "@/integrations/supabase/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Input } from "@/components/ui/input";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Users, Check, X, Loader2 } from "lucide-react";
import DashboardLayout from "@/components/shell/DashboardLayout";
import { PageContainer, PageHeader, StatusBadge } from "@/components/PageParts";
import { Rosette } from "@/components/record/Rosette";
import { cn } from "@/lib/utils";
import { DataGrid, type DataGridColumn } from "@/components/grid/DataGrid";
import { useServerGrid } from "@/hooks/useServerGrid";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { format } from "date-fns";
import { shareCertificates, SharePermission } from "@/lib/certificateAccess";

const OPTIONAL_SHARE_PERMISSIONS: { value: SharePermission; label: string; hint: string }[] = [
  { value: "verify", label: "Verify", hint: "Run the authenticity checks (file integrity, AI analysis, ledger record)" },
  { value: "download", label: "Download", hint: "Save a copy of the certificate file" },
];

interface AccessRequest {
  id: string;
  student_uid: string;
  status: string;
  requested_at: string;
  responded_at: string | null;
  interviewer_id: string;
  approved_certificate_ids: string[];
}

interface Certificate {
  id: string;
  certificate_name: string;
  issued_at: string;
  file_type: string;
}

interface RequestRow extends AccessRequest {
  certificate_name?: string;
  studentName?: string;
}

const STATUS_OPTIONS = [
  { value: "all", label: "All statuses" },
  { value: "pending", label: "Pending" },
  { value: "approved", label: "Approved" },
  { value: "denied", label: "Denied" },
];

const AccessRequests = () => {
  const { user, userRole } = useAuth();
  const { toast } = useToast();
  const [certificates, setCertificates] = useState<Certificate[]>([]);
  const [selectedCerts, setSelectedCerts] = useState<Record<string, string[]>>({});
  const [statusFilter, setStatusFilter] = useState("all");

  const [shareUserCode, setShareUserCode] = useState("");
  const [shareCertIds, setShareCertIds] = useState<string[]>([]);
  const [shareExpiresAt, setShareExpiresAt] = useState("");
  const [sharing, setSharing] = useState(false);
  const [sharePermissions, setSharePermissions] = useState<SharePermission[]>(["verify", "download"]);

  const [respondingId, setRespondingId] = useState<string | null>(null);
  const [reviewing, setReviewing] = useState<RequestRow | null>(null);
  const [allowDownload, setAllowDownload] = useState(true);

  const statusFilterMemo = useMemo(
    () => (statusFilter !== "all" ? [{ column: "status", operator: "eq", value: statusFilter } as const] : []),
    [statusFilter],
  );

  const table = useServerGrid<RequestRow>({
    buildQuery: () => supabase.from("access_requests").select("*"),
    searchColumns: ["student_uid", "interviewer_id"],
    initialSort: { column: "requested_at", ascending: false },
    initialPageSize: 25,
    filters: statusFilterMemo,
    enabled: !!user,
    urlKeyPrefix: "ar_",
    mapRow: (r) => r as RequestRow,
  });

  useEffect(() => {
    if (user && userRole === "student") {
      fetchCertificates();
    }
  }, [user, userRole]);

  const fetchCertificates = async () => {
    try {
      const { data, error } = await supabase
        .from("certificates")
        .select("id, certificate_name, issued_at, file_type")
        .eq("student_id", user?.id)
        .order("issued_at", { ascending: false });
      if (error) throw error;
      setCertificates(data || []);
    } catch (error) {
      console.error("Error fetching certificates:", error);
    }
  };

  const toggleShareCertificate = (certId: string) => {
    setShareCertIds((prev) => (prev.includes(certId) ? prev.filter((id) => id !== certId) : [...prev, certId]));
  };

  const toggleSharePermission = (permission: SharePermission) => {
    setSharePermissions((prev) => (prev.includes(permission) ? prev.filter((p) => p !== permission) : [...prev, permission]));
  };

  const handleShareSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!shareUserCode.trim()) {
      toast({ title: "Error", description: "Enter the interviewer’s user ID", variant: "destructive" });
      return;
    }
    if (shareCertIds.length === 0) {
      toast({ title: "Error", description: "Select at least one certificate", variant: "destructive" });
      return;
    }
    const permissions: SharePermission[] = ["view", ...sharePermissions];
    setSharing(true);
    try {
      await shareCertificates({ certificateIds: shareCertIds, interviewerUserCode: shareUserCode.trim(), expiresAt: shareExpiresAt ? new Date(shareExpiresAt).toISOString() : null, permissions });
      toast({ title: "Success", description: "Certificate(s) shared successfully" });
      setShareUserCode(""); setShareCertIds([]); setShareExpiresAt(""); setSharePermissions(["verify", "download"]);
    } catch (error: unknown) {
      toast({ title: "Error", description: getErrorMessage(error, "Failed to share certificate"), variant: "destructive" });
    } finally { setSharing(false); }
  };

  const toggleCertificate = (requestId: string, certId: string) => {
    setSelectedCerts((prev) => {
      const current = prev[requestId] || [];
      const updated = current.includes(certId) ? current.filter(id => id !== certId) : [...current, certId];
      return { ...prev, [requestId]: updated };
    });
  };

  const handleResponse = async (requestId: string, newStatus: "approved" | "denied") => {
    if (respondingId) return;
    setRespondingId(requestId);
    try {
      const updateData: { status: string; approved_certificate_ids?: string[]; allow_download?: boolean } = { status: newStatus };
      if (newStatus === "approved") {
        const selected = selectedCerts[requestId] || [];
        if (selected.length === 0) {
          toast({ title: "Error", description: "Please select at least one certificate to approve", variant: "destructive" });
          setRespondingId(null);
          return;
        }
        updateData.approved_certificate_ids = selected;
        updateData.allow_download = allowDownload;
      }
      const { error } = await supabase.from("access_requests").update(updateData).eq("id", requestId);
      if (error) throw error;
      toast({ title: "Success", description: `Request ${newStatus} successfully` });
      setSelectedCerts((prev) => { const updated = { ...prev }; delete updated[requestId]; return updated; });
      setReviewing(null);
      table.refetch();
    } catch (error: unknown) {
      console.error("Error handling response:", error);
      toast({ title: "Error", description: getErrorMessage(error, "Failed to update the request"), variant: "destructive" });
    } finally { setRespondingId(null); }
  };

  const selectableCerts = certificates.filter((c) => c.id);

  /** One selectable certificate, used when answering a request and when sharing. */
  const certChoice = (cert: Certificate, id: string, checked: boolean, onToggle: () => void, disabled = false) => (
    <Label
      key={cert.id}
      htmlFor={id}
      className={cn("flex cursor-pointer items-center gap-3 rounded-xl border p-3 font-normal", checked ? "border-primary bg-accent" : "border-border hover:border-input")}
    >
      <Checkbox id={id} checked={checked} onCheckedChange={onToggle} disabled={disabled} />
      <Rosette seed={cert.id} className="h-9 w-9 text-primary" />
      <span className="min-w-0">
        <span className="block break-words text-sm font-semibold">{cert.certificate_name}</span>
        <span className="field-label block">Issued {format(new Date(cert.issued_at), "PP")}</span>
      </span>
    </Label>
  );

  const columns: DataGridColumn<RequestRow>[] = [
    { id: "student_uid", header: "Student UID", accessorKey: "student_uid", sortable: true, cell: (v) => <span className="hash">{String(v)}</span> },
    { id: "requested_at", header: "Requested", accessorKey: "requested_at", sortable: true, cell: (v) => format(new Date(String(v)), "PPP") },
    { id: "responded_at", header: "Answered", accessorKey: "responded_at", cell: (v) => (v ? format(new Date(String(v)), "PPP") : "—") },
    {
      id: "status",
      header: "Status",
      accessorKey: "status",
      sortable: true,
      cell: (v) => (
        <StatusBadge
          state={v === "approved" ? "VALID" : v === "denied" ? "REVOKED" : "EXPIRED"}
          label={String(v).replace(/^\w/, (c) => c.toUpperCase())}
        />
      ),
    },
    {
      id: "actions",
      header: userRole === "student" ? "Your answer" : "Access",
      cell: (_v, request) => {
        if (request.status !== "pending" || userRole !== "student") {
          const shared = request.approved_certificate_ids?.length ?? 0;
          if (shared === 0) return "—";
          return `${shared} certificate${shared === 1 ? "" : "s"} shared`;
        }
        return (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => { setAllowDownload(true); setReviewing(request); }} disabled={respondingId !== null}>
              <Check className="h-4 w-4" /> Review and approve
            </Button>
            <Button size="sm" variant="outline" onClick={() => handleResponse(request.id, "denied")} disabled={respondingId !== null}>
              {respondingId === request.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <X className="h-4 w-4" />} Deny
            </Button>
          </div>
        );
      },
    },
  ];

  const requestsList = (
    <DataGrid<RequestRow>
      columns={columns}
      rows={table.rows}
      loading={table.loading}
      error={table.error}
      rowKey={(r) => r.id}
      searchValue={table.search}
      onSearchChange={table.setSearch}
      searchPlaceholder="Search student UID or interviewer ID"
      sort={table.sort}
      onSortChange={(s) => { table.setSort(s); table.setPage(0); }}
      page={table.page}
      setPage={table.setPage}
      pageCount={table.pageCount}
      count={table.count}
      pageSize={table.pageSize}
      toolbarExtras={
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger className="w-[11rem]" aria-label="Filter by status">
            <SelectValue placeholder="All statuses" />
          </SelectTrigger>
          <SelectContent>
            {STATUS_OPTIONS.map((o) => (
              <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>
            ))}
          </SelectContent>
        </Select>
      }
      emptyIcon={Users}
      emptyTitle="No access requests found"
      emptyDescription={userRole === "student" ? "When an interviewer requests access to your certificates, it will appear here." : "Requests you send to students will appear here."}
    />
  );

  const shareForm = (
    <form onSubmit={handleShareSubmit} className="grid gap-4 lg:grid-cols-[1.2fr_1fr]">
      <fieldset className="sheet-surface space-y-3 p-5">
        <legend className="sr-only">Certificates to share</legend>
        <h2 className="text-lg font-bold">What to share</h2>
        {selectableCerts.length === 0 ? (
          <p className="text-sm text-muted-foreground">No certificates available</p>
        ) : (
          <div className="grid gap-2">
            {selectableCerts.map((cert) => certChoice(cert, `share-${cert.id}`, shareCertIds.includes(cert.id), () => toggleShareCertificate(cert.id), sharing))}
          </div>
        )}
      </fieldset>

      <div className="sheet-surface space-y-5 self-start p-5">
        <h2 className="text-lg font-bold">Who, and on what terms</h2>
        <div className="space-y-2">
          <Label htmlFor="shareUserCode">Interviewer user ID</Label>
          <Input id="shareUserCode" placeholder="USR-XXXXXXXX" value={shareUserCode} onChange={(e) => setShareUserCode(e.target.value)} disabled={sharing} className="font-mono" />
          <p className="field-label">Ask the interviewer for it. Access starts immediately.</p>
        </div>
        <fieldset className="space-y-3">
          <legend className="mb-2 text-sm font-semibold">Permissions</legend>
          <div className="flex items-start gap-3">
            <Checkbox id="share-perm-view" checked disabled />
            <Label htmlFor="share-perm-view" className="font-normal">
              <span className="block font-semibold">View</span>
              <span className="field-label block">Always granted: see the certificate details</span>
            </Label>
          </div>
          {OPTIONAL_SHARE_PERMISSIONS.map((permission) => (
            <div key={permission.value} className="flex items-start gap-3">
              <Checkbox id={`share-perm-${permission.value}`} checked={sharePermissions.includes(permission.value)} onCheckedChange={() => toggleSharePermission(permission.value)} disabled={sharing} />
              <Label htmlFor={`share-perm-${permission.value}`} className="cursor-pointer font-normal">
                <span className="block font-semibold">{permission.label}</span>
                <span className="field-label block">{permission.hint}</span>
              </Label>
            </div>
          ))}
        </fieldset>
        <div className="space-y-2">
          <Label htmlFor="shareExpiresAt">Expiry (optional)</Label>
          <Input id="shareExpiresAt" type="date" value={shareExpiresAt} onChange={(e) => setShareExpiresAt(e.target.value)} disabled={sharing} />
        </div>
        <Button type="submit" size="lg" className="w-full" disabled={sharing}>
          {sharing && <Loader2 className="h-4 w-4 animate-spin" />}
          {sharing ? "Sharing…" : shareCertIds.length > 1 ? `Share ${shareCertIds.length} certificates` : "Share certificate"}
        </Button>
      </div>
    </form>
  );

  const reviewSelected = reviewing ? selectedCerts[reviewing.id] || [] : [];

  return (
    <DashboardLayout>
      <PageContainer>
        <PageHeader
          title={userRole === "student" ? "Who can see your certificates" : "My access requests"}
          description={userRole === "student" ? "Answer interviewers who ask for access, or share with one directly." : "The status of every request you have sent to students."}
        />
        {userRole === "student" ? (
          <Tabs defaultValue="requests">
            <TabsList>
              <TabsTrigger value="requests">Requests</TabsTrigger>
              <TabsTrigger value="share">Share directly</TabsTrigger>
            </TabsList>
            <TabsContent value="requests">{requestsList}</TabsContent>
            <TabsContent value="share">{shareForm}</TabsContent>
          </Tabs>
        ) : (
          requestsList
        )}

        <Dialog open={!!reviewing} onOpenChange={(open) => !open && setReviewing(null)}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Choose what to share</DialogTitle>
              <DialogDescription>
                {reviewing && <>Requested on {format(new Date(reviewing.requested_at), "PPP")}. The interviewer sees only the certificates you tick.</>}
              </DialogDescription>
            </DialogHeader>
            {reviewing && (
              <>
                {selectableCerts.length === 0 ? (
                  <p className="text-sm text-muted-foreground">No certificates available</p>
                ) : (
                  <div className="grid max-h-[45vh] gap-2 overflow-y-auto p-0.5">
                    {selectableCerts.map((cert) => certChoice(cert, `${reviewing.id}-${cert.id}`, reviewSelected.includes(cert.id), () => toggleCertificate(reviewing.id, cert.id)))}
                  </div>
                )}
                <div className="flex items-start gap-3">
                  <Checkbox id="approve-allow-download" checked={allowDownload} onCheckedChange={(v) => setAllowDownload(v === true)} disabled={respondingId !== null} />
                  <Label htmlFor="approve-allow-download" className="cursor-pointer font-normal">
                    <span className="block font-semibold">Let them download copies</span>
                    <span className="field-label block">Untick to let them view and verify only.</span>
                  </Label>
                </div>
                <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
                  <Button variant="outline" onClick={() => handleResponse(reviewing.id, "denied")} disabled={respondingId !== null}>
                    Deny request
                  </Button>
                  <Button onClick={() => handleResponse(reviewing.id, "approved")} disabled={reviewSelected.length === 0 || respondingId !== null}>
                    {respondingId === reviewing.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Check className="h-4 w-4" />}
                    Approve{reviewSelected.length > 0 ? ` and share ${reviewSelected.length}` : ""}
                  </Button>
                </div>
              </>
            )}
          </DialogContent>
        </Dialog>
      </PageContainer>
    </DashboardLayout>
  );
};

export default AccessRequests;
