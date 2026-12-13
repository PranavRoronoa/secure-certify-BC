import { useCallback, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import { supabase } from "@/integrations/supabase/client";
import {
  searchStudents,
  getStudentAccount,
  type StudentRole,
  type StudentSearchResult,
  type StudentAccountDetail,
} from "@/lib/studentSearchApi";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { Users, Eye, Loader2 } from "lucide-react";
import DashboardLayout from "@/components/shell/DashboardLayout";
import { KV, KVList, PageContainer, PageHeader } from "@/components/PageParts";
import { Rosette } from "@/components/record/Rosette";
import { DataGrid, type DataGridColumn } from "@/components/grid/DataGrid";
import { useServerGrid } from "@/hooks/useServerGrid";

const ROLE_OPTIONS: { value: StudentRole; label: string }[] = [
  { value: "student", label: "Student" },
  { value: "interviewer", label: "Interviewer" },
  { value: "certificate_provider", label: "Certificate provider" },
  { value: "student_admin", label: "Student admin" },
];

const ROLE_LABELS: Record<string, string> = Object.fromEntries(
  ROLE_OPTIONS.map((r) => [r.value, r.label]),
);

const formatDate = (iso: string | null) => {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleDateString();
};

const ManageUsers = () => {
  const { userRole } = useAuth();
  const { toast } = useToast();
  const isAdmin = userRole === "student_admin";
  const navigate = useNavigate();

  const [roleFilter, setRoleFilter] = useState<StudentRole | "all">("all");
  const [detail, setDetail] = useState<StudentAccountDetail | null>(null);
  const [detailLoadingId, setDetailLoadingId] = useState<string | null>(null);

  const table = useServerGrid<StudentSearchResult>({
    fetchPage: ({ search, sort, page, pageSize }) =>
      searchStudents({
        q: search,
        role: isAdmin ? roleFilter : "all",
        page: page + 1,
        pageSize,
        sortColumn: (sort.column as "full_name" | "email" | "student_uid" | "created_at") || "created_at",
        sortDir: sort.ascending ? "asc" : "desc",
      }).then((result) => ({
        rows: result.data,
        count: result.total,
        hasMore: (page + 1) * pageSize < result.total,
      })),
    initialSort: { column: "created_at", ascending: false },
    initialPageSize: 10,
    urlKeyPrefix: "mu_",
    deps: [roleFilter],
  });

  const handleRoleChange = async (userId: string, newRole: string) => {
    if (!isAdmin) return;
    try {
      const roleValue = newRole as StudentRole;
      const { data: existingRole } = await supabase
        .from("user_roles")
        .select("id")
        .eq("user_id", userId)
        .maybeSingle();
      if (existingRole) {
        const { error } = await supabase.from("user_roles").update({ role: roleValue }).eq("user_id", userId);
        if (error) throw error;
      } else {
        const { error } = await supabase.from("user_roles").insert([{ user_id: userId, role: roleValue }]);
        if (error) throw error;
      }
      toast({ title: "Success", description: "User role updated successfully" });
      table.refetch();
    } catch (error: unknown) {
      toast({ title: "Error", description: getErrorMessage(error, "Failed to update user role"), variant: "destructive" });
    }
  };

  const openDetail = useCallback(async (id: string) => {
    setDetailLoadingId(id);
    try {
      setDetail(await getStudentAccount(id));
    } catch (error: unknown) {
      toast({ title: "Error", description: getErrorMessage(error, "Failed to load the account"), variant: "destructive" });
    } finally {
      setDetailLoadingId(null);
    }
  }, [toast]);

  const columns: DataGridColumn<StudentSearchResult>[] = [
    {
      id: "full_name",
      header: "Name",
      accessorKey: "full_name",
      sortable: true,
      cell: (v, row) => (
        <span className="flex items-center gap-2.5 font-semibold">
          <Rosette seed={row.id} className="h-8 w-8 text-primary" />
          {v ? String(v) : "—"}
        </span>
      ),
    },
    { id: "email", header: "Email", accessorKey: "email", sortable: true, cell: (v) => <span className="break-all">{String(v)}</span> },
    {
      id: "student_uid",
      header: "Student UID",
      accessorKey: "student_uid",
      sortable: true,
      cell: (v) => (v ? <code className="hash">{String(v)}</code> : "—"),
    },
    {
      id: "role",
      header: "Role",
      cell: (_v, row) =>
        isAdmin ? (
          <Select value={row.role || ""} onValueChange={(value) => handleRoleChange(row.id, value)}>
            <SelectTrigger className="w-full max-w-[13rem]" aria-label={`Role for ${row.full_name ?? row.email}`}>
              <SelectValue placeholder="Assign role" />
            </SelectTrigger>
            <SelectContent>
              {ROLE_OPTIONS.map((r) => (
                <SelectItem key={r.value} value={r.value}>{r.label}</SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : row.role ? (
          <Badge variant="secondary">{ROLE_LABELS[row.role] ?? row.role}</Badge>
        ) : (
          "—"
        ),
    },
    {
      id: "actions",
      header: "",
      cell: (_v, row) => (
        <Button variant="ghost" size="sm" onClick={() => openDetail(row.id)} disabled={detailLoadingId === row.id} aria-label={`View details for ${row.full_name ?? row.email}`}>
          {detailLoadingId === row.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Eye className="h-4 w-4" />}
          Details
        </Button>
      ),
    },
  ];

  return (
    <DashboardLayout>
      <PageContainer>
        <PageHeader
          title={isAdmin ? "Manage users" : "Student search"}
          description={isAdmin ? "Every account, and the role each one holds." : "Find a student account by name, email or student UID."}
        />
          <DataGrid<StudentSearchResult>
            columns={columns}
            rows={table.rows}
            loading={table.loading}
            error={table.error}
            rowKey={(u) => u.id}
            searchValue={table.search}
            onSearchChange={table.setSearch}
            searchPlaceholder="Search by name, email or student UID…"
            sort={table.sort}
            onSortChange={(s) => { table.setSort(s); table.setPage(0); }}
            page={table.page}
            setPage={table.setPage}
            pageCount={table.pageCount}
            count={table.count}
            pageSize={table.pageSize}
            onPageSizeChange={table.setPageSize}
            emptyIcon={Users}
            emptyTitle={table.search ? "No accounts match your search" : "No accounts found"}
            toolbarExtras={
              isAdmin ? (
                <Select value={roleFilter} onValueChange={(value) => { setRoleFilter(value as StudentRole | "all"); table.setPage(0); }}>
                  <SelectTrigger className="w-[200px]" aria-label="Filter by role">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All roles</SelectItem>
                    {ROLE_OPTIONS.map((r) => (
                      <SelectItem key={r.value} value={r.value}>{r.label}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              ) : undefined
            }
          loadingLabel="Loading accounts…"
          />
        <Dialog open={detail !== null} onOpenChange={(open) => !open && setDetail(null)}>
          <DialogContent className="max-w-md">
            <DialogHeader>
              <DialogTitle>Account details</DialogTitle>
              <DialogDescription>{detail ? detail.full_name || detail.email : ""}</DialogDescription>
            </DialogHeader>
            {detail && (
              <>
                <KVList>
                  <KV label="Full name">{detail.full_name || "—"}</KV>
                  <KV label="Email"><span className="break-all">{detail.email}</span></KV>
                  <KV label="Student UID" mono>{detail.student_uid || "—"}</KV>
                  <KV label="Role">{detail.role ? ROLE_LABELS[detail.role] ?? detail.role : "—"}</KV>
                  <KV label="Joined">{formatDate(detail.created_at)}</KV>
                  <KV label="Last updated">{formatDate(detail.updated_at)}</KV>
                </KVList>
                {userRole === "interviewer" && detail.student_uid && (
                  <Button onClick={() => navigate("/dashboard/request-access", { state: { studentUid: detail.student_uid } })}>
                    Request access to their certificates
                  </Button>
                )}
              </>
            )}
          </DialogContent>
        </Dialog>
      </PageContainer>
    </DashboardLayout>
  );
};

export default ManageUsers;
