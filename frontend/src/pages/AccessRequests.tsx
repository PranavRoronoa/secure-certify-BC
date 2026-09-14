import { useMemo, useEffect, useState } from "react";
import { useAuth } from "@/contexts/AuthContext";
import { supabase } from "@/integrations/supabase/client";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Users, Check, X, FileText, Share2, Loader2, ShieldCheck } from "lucide-react";
import DashboardLayout from "@/components/DashboardLayout";
import { PageContainer, PageHeader } from "@/components/PageParts";
import { DataGrid, type DataGridColumn } from "@/components/grid/DataGrid";
import { useServerGrid } from "@/hooks/useServerGrid";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { format } from "date-fns";
import { shareCertificates, SharePermission } from "@/lib/certificateAccess";

// "view" is granted by every share and is not offered as a choice: the
// server's metadata lookup requires view-or-verify, so a download-only grant
// would let an interviewer fetch the file while the certificate stayed
// invisible in their list. Only the two optional permissions are toggleable.
const OPTIONAL_SHARE_PERMISSIONS: { value: SharePermission; label: string; hint: string }[] = [
  {
    value: "verify",
    label: "Verify",
    hint: "Run the authenticity checks (file integrity, AI analysis, blockchain record)",
  },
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

  // Direct-share form state (student -> interviewer by User ID)
  const [shareUserCode, setShareUserCode] = useState("");
  const [shareCertIds, setShareCertIds] = useState<string[]>([]);
  const [shareExpiresAt, setShareExpiresAt] = useState("");
  const [sharing, setSharing] = useState(false);
  // Both optional permissions start selected, so a share created without
  // touching these controls carries the same ["view","verify","download"] as
  // every share created before this control existed.
  const [sharePermissions, setSharePermissions] = useState<SharePermission[]>(["verify", "download"]);

  // Which request is currently being approved/denied, so its buttons can be
  // disabled and show progress instead of allowing a double submission.
  const [respondingId, setRespondingId] = useState<string | null>(null);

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
    setShareCertIds((prev) =>
      prev.includes(certId) ? prev.filter((id) => id !== certId) : [...prev, certId]
    );
  };

  const toggleSharePermission = (permission: SharePermission) => {
    setSharePermissions((prev) =>
      prev.includes(permission) ? prev.filter((p) => p !== permission) : [...prev, permission]
    );
  };

  const handleShareSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!shareUserCode.trim()) {
      toast({ title: "Error", description: "Enter the interviewer's User ID", variant: "destructive" });
      return;
    }
    if (shareCertIds.length === 0) {
      toast({ title: "Error", description: "Select at least one certificate", variant: "destructive" });
      return;
    }

    // "view" is always included, so the list can never reach the server empty
    // and a download-only grant is impossible.
    const permissions: SharePermission[] = ["view", ...sharePermissions];

    setSharing(true);
    try {
      await shareCertificates({
        certificateIds: shareCertIds,
        interviewerUserCode: shareUserCode.trim(),
        expiresAt: shareExpiresAt ? new Date(shareExpiresAt).toISOString() : null,
        permissions,
      });
      toast({ title: "Success", description: "Certificate(s) shared successfully" });
      setShareUserCode("");
      setShareCertIds([]);
      setShareExpiresAt("");
      setSharePermissions(["verify", "download"]);
    } catch (error: unknown) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to share certificate"),
        variant: "destructive",
      });
    } finally {
      setSharing(false);
    }
  };

  const toggleCertificate = (requestId: string, certId: string) => {
    setSelectedCerts(prev => {
      const current = prev[requestId] || [];
      const updated = current.includes(certId)
        ? current.filter(id => id !== certId)
        : [...current, certId];
      return { ...prev, [requestId]: updated };
    });
  };

  const handleResponse = async (requestId: string, newStatus: "approved" | "denied") => {
    if (respondingId) return;
    setRespondingId(requestId);
    try {
      const updateData: { status: string; approved_certificate_ids?: string[] } = {
        status: newStatus,
      };

      if (newStatus === "approved") {
        const selected = selectedCerts[requestId] || [];

        if (selected.length === 0) {
          toast({
            title: "Error",
            description: "Please select at least one certificate to approve",
            variant: "destructive",
          });
          setRespondingId(null);
          return;
        }
        updateData.approved_certificate_ids = selected;
      }

      const { error } = await supabase
        .from("access_requests")
        .update(updateData)
        .eq("id", requestId);

      if (error) throw error;

      toast({
        title: "Success",
        description: `Request ${newStatus} successfully`,
      });

      setSelectedCerts(prev => {
        const updated = { ...prev };
        delete updated[requestId];
        return updated;
      });

      table.refetch();
    } catch (error: unknown) {
      console.error("Error handling response:", error);
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to update the request"),
        variant: "destructive",
      });
    } finally {
      setRespondingId(null);
    }
  };

  const columns: DataGridColumn<RequestRow>[] = [
    {
      id: "student_uid",
      header: "Student UID",
      accessorKey: "student_uid",
      sortable: true,
    },
    {
      id: "requested_at",
      header: "Requested",
      accessorKey: "requested_at",
      sortable: true,
      cell: (v) => format(new Date(String(v)), "PPP"),
    },
    {
      id: "responded_at",
      header: "Responded",
      accessorKey: "responded_at",
      cell: (v) => (v ? format(new Date(String(v)), "PPP") : <span className="text-muted-foreground">—</span>),
    },
    {
      id: "status",
      header: "Status",
      accessorKey: "status",
      sortable: true,
      cell: (v) => (
        <Badge
          variant={
            v === "approved" ? "default" : v === "denied" ? "destructive" : "secondary"
          }
        >
          {String(v)}
        </Badge>
      ),
    },
    {
      id: "actions",
      header: "Actions",
      cell: (_v, request) => {
        if (request.status !== "pending" || userRole !== "student") {
          return request.approved_certificate_ids?.length > 0 ? (
            <span className="text-xs text-muted-foreground">
              {request.approved_certificate_ids.length} certificate(s) shared
            </span>
          ) : (
            <span className="text-xs text-muted-foreground">—</span>
          );
        }

        const selected = selectedCerts[request.id] || [];
        const selectableCerts = certificates.filter((c) => c.id);

        return (
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <FileText className="h-4 w-4 text-muted-foreground" />
              <span className="text-xs font-medium text-muted-foreground">Share:</span>
            </div>
            {selectableCerts.length === 0 ? (
              <p className="text-xs text-muted-foreground">No certificates available</p>
            ) : (
              <div className="max-h-28 space-y-1 overflow-y-auto">
                {selectableCerts.map((cert) => (
                  <div key={cert.id} className="flex items-center gap-2">
                    <Checkbox
                      id={`${request.id}-${cert.id}`}
                      checked={selected.includes(cert.id)}
                      onCheckedChange={() => toggleCertificate(request.id, cert.id)}
                    />
                    <Label htmlFor={`${request.id}-${cert.id}`} className="text-xs font-normal cursor-pointer">
                      {cert.certificate_name}
                    </Label>
                  </div>
                ))}
              </div>
            )}
            <div className="flex gap-2">
              <Button
                size="sm"
                onClick={() => handleResponse(request.id, "approved")}
                disabled={selected.length === 0 || respondingId !== null}
              >
                {respondingId === request.id ? (
                  <Loader2 className="h-4 w-4 mr-1 animate-spin" />
                ) : (
                  <Check className="h-4 w-4 mr-1" />
                )}
                Approve
              </Button>
              <Button
                size="sm"
                variant="destructive"
                onClick={() => handleResponse(request.id, "denied")}
                disabled={respondingId !== null}
              >
                {respondingId === request.id ? (
                  <Loader2 className="h-4 w-4 mr-1 animate-spin" />
                ) : (
                  <X className="h-4 w-4 mr-1" />
                )}
                Deny
              </Button>
            </div>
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
      searchPlaceholder="Search student UID or interviewer ID…"
      sort={table.sort}
      onSortChange={(s) => {
        table.setSort(s);
        table.setPage(0);
      }}
      page={table.page}
      setPage={table.setPage}
      pageCount={table.pageCount}
      count={table.count}
      pageSize={table.pageSize}
      toolbarExtras={
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger className="w-[150px] h-8 text-xs" aria-label="Filter by status">
            <SelectValue placeholder="All statuses" />
          </SelectTrigger>
          <SelectContent>
            {STATUS_OPTIONS.map((o) => (
              <SelectItem key={o.value} value={o.value}>
                {o.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      }
      emptyIcon={Users}
      emptyTitle="No access requests found"
      emptyDescription={
        userRole === "student"
          ? "When an interviewer requests access to your certificates, it will appear here."
          : "Requests you send to students will appear here."
      }
    />
  );

  const shareCard = (
    <Card>
      <div className="p-6 space-y-4">
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <Share2 className="h-5 w-5" />
            <h2 className="text-lg font-semibold">Share a Certificate Directly</h2>
          </div>
          <p className="text-sm text-muted-foreground">
            Enter an interviewer's User ID (e.g. USR-XXXXXXXX) to grant them access immediately
          </p>
        </div>

        <form onSubmit={handleShareSubmit} className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="shareUserCode">Interviewer User ID</Label>
            <Input
              id="shareUserCode"
              placeholder="USR-XXXXXXXX"
              value={shareUserCode}
              onChange={(e) => setShareUserCode(e.target.value)}
              disabled={sharing}
            />
          </div>

          <div className="space-y-2">
            <Label className="text-sm font-semibold flex items-center gap-2">
              <FileText className="h-4 w-4" />
              Select Certificates
            </Label>
            {certificates.filter((c) => c.id).length === 0 ? (
              <p className="text-sm text-muted-foreground">No certificates available</p>
            ) : (
              <div className="space-y-2">
                {/* Retired pre-Phase-4 rows have a NULL id: the server
                    cannot resolve them, so sharing one fails with a
                    misleading "not yours" error. They are filtered out
                    here; the key/id fallback below stays as a guard. */}
                {certificates.filter((cert) => cert.id).map((cert) => (
                  <div key={cert.id} className="flex items-center space-x-2">
                    <Checkbox
                      id={`share-${cert.id}`}
                      checked={shareCertIds.includes(cert.id)}
                      onCheckedChange={() => toggleShareCertificate(cert.id)}
                    />
                    <Label htmlFor={`share-${cert.id}`} className="text-sm font-normal cursor-pointer flex-1">
                      {cert.certificate_name}
                      <span className="text-muted-foreground ml-2">
                        ({format(new Date(cert.issued_at), "PP")})
                      </span>
                    </Label>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="space-y-2">
            <Label className="text-sm font-semibold flex items-center gap-2">
              <ShieldCheck className="h-4 w-4" />
              Permissions
            </Label>
            <div className="space-y-2">
              <div className="flex items-center space-x-2">
                <Checkbox id="share-perm-view" checked disabled />
                <Label
                  htmlFor="share-perm-view"
                  className="text-sm font-normal flex-1 text-muted-foreground"
                >
                  View
                  <span className="ml-2">Always granted &mdash; see the certificate details</span>
                </Label>
              </div>
              {OPTIONAL_SHARE_PERMISSIONS.map((permission) => (
                <div key={permission.value} className="flex items-center space-x-2">
                  <Checkbox
                    id={`share-perm-${permission.value}`}
                    checked={sharePermissions.includes(permission.value)}
                    onCheckedChange={() => toggleSharePermission(permission.value)}
                    disabled={sharing}
                  />
                  <Label
                    htmlFor={`share-perm-${permission.value}`}
                    className="text-sm font-normal cursor-pointer flex-1"
                  >
                    {permission.label}
                    <span className="text-muted-foreground ml-2">{permission.hint}</span>
                  </Label>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <Label htmlFor="shareExpiresAt">Expiry (optional)</Label>
            <Input
              id="shareExpiresAt"
              type="date"
              value={shareExpiresAt}
              onChange={(e) => setShareExpiresAt(e.target.value)}
              disabled={sharing}
            />
          </div>

          <Button type="submit" disabled={sharing}>
            {sharing && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
            {sharing ? "Sharing..." : "Share Certificate"}
          </Button>
        </form>
      </div>
    </Card>
  );

  return (
    <DashboardLayout>
      <PageContainer>
        <PageHeader
          title={userRole === "student" ? "Certificate Access Requests" : "My Access Requests"}
          description={
            userRole === "student"
              ? "Manage requests from interviewers to access your certificates"
              : "View the status of your certificate access requests"
          }
        />

        {userRole === "student" ? (
          <Tabs defaultValue="requests" className="w-full">
            <TabsList className="grid w-full max-w-md grid-cols-2 mb-6">
              <TabsTrigger value="requests">Requests</TabsTrigger>
              <TabsTrigger value="share">Share Directly</TabsTrigger>
            </TabsList>

            <TabsContent value="requests" className="space-y-4">
              <p className="text-sm text-muted-foreground">
                Review and respond to interviewers who want access to your certificates.
              </p>
              {requestsList}
            </TabsContent>

            <TabsContent value="share" className="space-y-4">
              <p className="text-sm text-muted-foreground">
                Give an interviewer access to selected certificates using their User ID.
              </p>
              {shareCard}
            </TabsContent>
          </Tabs>
        ) : (
          requestsList
        )}
      </PageContainer>
    </DashboardLayout>
  );
};

export default AccessRequests;