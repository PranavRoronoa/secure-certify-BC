import { useCallback, useState } from "react";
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
import { Users, Eye, IdCard, Loader2 } from "lucide-react";
import DashboardLayout from "@/components/DashboardLayout";
import { PageContainer, PageHeader, LoadingState } from "@/components/PageParts";
import { DataGrid, type DataGridColumn } from "@/components/grid/DataGrid";
import { useServerGrid } from "@/hooks/useServerGrid";

// The student directory, shared by two roles.
//
//   Admin      manages it — every account is listed, roles are assignable, and
//              the role column is a control.
//   Interviewer looks a student up, to get the account id and UID needed to
//              request access to their certificates. The role column is inert
//      for them, and the server separately pins their view to student accounts.
//
// The role column is rendered but disabled for an interviewer rather than
// hidden, so the page has the same shape for both audiences; the server rejects
// the write regardless, so this is presentation only, not the control.
const ROLE_OPTIONS: { value: StudentRole; label: string }[] = [
  { value: "student", label: "Student" },
  { value: "interviewer", label: "Interviewer" },
  { value: "certificate_provider", label: "Certificate Provider" },
  { value: "student_admin", label: "Student Admin" },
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

  // The role filter is page-owned state, not URL-persisted: it is a scope
  // toggle rather than part of the saved view, and the interviewer never sees
  // it (the server pins them to students regardless of what is sent).
  const [roleFilter, setRoleFilter] = useState<StudentRole | "all">("all");

  const [detail, setDetail] = useState<StudentAccountDetail | null>(null);
  // Which row's Details button is mid-request. Tracked per-row rather than as
  // a single boolean so the spinner lands on the button that was clicked.
  const [detailLoadingId, setDetailLoadingId] = useState<string | null>(null);

  // Data comes from the purpose-built search endpoint rather than
  // POST /api/query: the `profiles` authorizer on the generic path lets only an
  // admin read across accounts, so an interviewer could not be served from it.
  // useServerGrid supplies the debounce, URL persistence and paging either way.
  const table = useServerGrid<StudentSearchResult>({
    fetchPage: ({ search, sort, page, pageSize }) =>
      searchStudents({
        q: search,
        role: isAdmin ? roleFilter : "all",
        page: page + 1, // the endpoint is 1-based; the grid is 0-based
        pageSize,
        sortColumn: (sort.column as "full_name" | "email" | "student_uid" | "created_at") || "created_at",
        sortDir: sort.ascending ? "asc" : "desc",
      }),
    initialSort: { column: "created_at", ascending: false },
    initialPageSize: 10,
    urlKeyPrefix: "mu_",
    // `fetchPage` closes over `roleFilter`, and useServerGrid deliberately does
    // not take its own identity as a dependency — it is an inline arrow here, so
    // depending on it would rebuild the fetcher on every render and refetch in a
    // loop. `roleFilter` is the only captured value that actually changes, so it
    // is declared here explicitly. Without this, changing the role filter while
    // sitting on page 0 (where setPage(0) is a no-op) would leave the grid
    // showing the previous role's rows and never re-request.
    deps: [roleFilter],
  });

  // The endpoint returns each account's role, so the extra per-page role lookup
  // the page used to do is gone — the grid is a single request per page.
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
        const { error } = await supabase
          .from("user_roles")
          .update({ role: roleValue })
          .eq("user_id", userId);
        if (error) throw error;
      } else {
        const { error } = await supabase
          .from("user_roles")
          .insert([{ user_id: userId, role: roleValue }]);
        if (error) throw error;
      }

      toast({ title: "Success", description: "User role updated successfully" });
      table.refetch();
    } catch (error: unknown) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to update user role"),
        variant: "destructive",
      });
    }
  };

  // Opening a result fetches the account again rather than reusing the row.
  // The row is a summary; this is the authoritative record, and a separate
  // fetch means the detail view is an authorization check in its own right
  // instead of a client-side widening of what the list already returned.
  const openDetail = useCallback(async (id: string) => {
    setDetailLoadingId(id);
    try {
      setDetail(await getStudentAccount(id));
    } catch (error: unknown) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to load the account"),
        variant: "destructive",
      });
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
    },
    {
      id: "email",
      header: "Email",
      accessorKey: "email",
      sortable: true,
      cell: (v) => <span className="break-all">{String(v)}</span>,
    },
    {
      id: "student_uid",
      header: "Student UID",
      accessorKey: "student_uid",
      sortable: true,
      cell: (v) =>
        v ? (
          <code className="text-xs">{String(v)}</code>
        ) : (
          <span className="text-muted-foreground">—</span>
        ),
    },
    {
      id: "role",
      header: "Role",
      cell: (_v, row) => (
        <div className="flex items-center gap-2">
          {isAdmin ? (
            <>
              <Select
                value={row.role || ""}
                onValueChange={(value) => handleRoleChange(row.id, value)}
              >
                <SelectTrigger
                  className="w-[180px]"
                  aria-label={`Role for ${row.full_name ?? row.email}`}
                >
                  <SelectValue placeholder="Assign role" />
                </SelectTrigger>
                <SelectContent>
                  {ROLE_OPTIONS.map((r) => (
                    <SelectItem key={r.value} value={r.value}>
                      {r.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {row.role && <Badge variant="secondary">{ROLE_LABELS[row.role] ?? row.role}</Badge>}
            </>
          ) : (
            row.role && <Badge variant="secondary">{ROLE_LABELS[row.role] ?? row.role}</Badge>
          )}
        </div>
      ),
    },
    {
      id: "actions",
      header: "",
      cell: (_v, row) => (
        <Button
          variant="ghost"
          size="sm"
          onClick={() => openDetail(row.id)}
          disabled={detailLoadingId === row.id}
          aria-label={`View details for ${row.full_name ?? row.email}`}
        >
          {detailLoadingId === row.id ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <Eye className="h-4 w-4" />
          )}
          Details
        </Button>
      ),
    },
  ];

  return (
    <DashboardLayout>
      <PageContainer>
        <PageHeader
          title={isAdmin ? "Manage Users" : "Student Search"}
          description={
            isAdmin
              ? "View and manage all user accounts"
              : "Find a student account by name, email or Student UID"
          }
        />

        {table.loading && table.rows.length === 0 ? (
          <LoadingState label="Loading accounts..." />
        ) : (
          <DataGrid<StudentSearchResult>
            columns={columns}
            rows={table.rows}
            loading={table.loading}
            error={table.error}
            rowKey={(u) => u.id}
            searchValue={table.search}
            onSearchChange={table.setSearch}
            searchPlaceholder="Search by name, email or Student UID..."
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
            onPageSizeChange={table.setPageSize}
            emptyIcon={Users}
            emptyTitle={table.search ? "No accounts match your search" : "No accounts found"}
            toolbarExtras={
              isAdmin ? (
                <Select
                  value={roleFilter}
                  onValueChange={(value) => {
                    setRoleFilter(value as StudentRole | "all");
                    table.setPage(0);
                  }}
                >
                  <SelectTrigger className="w-[200px]" aria-label="Filter by role">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All roles</SelectItem>
                    {ROLE_OPTIONS.map((r) => (
                      <SelectItem key={r.value} value={r.value}>
                        {r.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              ) : undefined
            }
          />
        )}

        {/*
          The account detail. A dialog rather than a route: an interviewer's
          view of another person's profile is not something the profile page
          itself can render (that page is scoped to the signed-in account), and
          inventing a second profile route would duplicate it.
        */}
        <Dialog open={detail !== null} onOpenChange={(open) => !open && setDetail(null)}>
          <DialogContent className="max-w-md">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <IdCard className="h-5 w-5" />
                Account details
              </DialogTitle>
              <DialogDescription>
                {detail ? detail.full_name || detail.email : ""}
              </DialogDescription>
            </DialogHeader>
            {detail && (
              <dl className="space-y-3 text-sm">
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">Full name</dt>
                  <dd className="text-right font-medium">{detail.full_name || "—"}</dd>
                </div>
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">Email</dt>
                  <dd className="text-right font-medium break-all">{detail.email}</dd>
                </div>
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">Student UID</dt>
                  <dd className="text-right font-mono font-medium">
                    {detail.student_uid || "—"}
                  </dd>
                </div>
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">Role</dt>
                  <dd className="text-right font-medium">
                    {detail.role ? ROLE_LABELS[detail.role] ?? detail.role : "—"}
                  </dd>
                </div>
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">Joined</dt>
                  <dd className="text-right font-medium">{formatDate(detail.created_at)}</dd>
                </div>
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">Last updated</dt>
                  <dd className="text-right font-medium">{formatDate(detail.updated_at)}</dd>
                </div>
              </dl>
            )}
          </DialogContent>
        </Dialog>
      </PageContainer>
    </DashboardLayout>
  );
};

export default ManageUsers;
