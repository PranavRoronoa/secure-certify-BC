import { useCallback, useEffect, useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { Users } from "lucide-react";
import DashboardLayout from "@/components/DashboardLayout";
import { PageContainer, PageHeader, LoadingState } from "@/components/PageParts";
import { DataGrid, type DataGridColumn } from "@/components/grid/DataGrid";
import { useServerGrid } from "@/hooks/useServerGrid";

interface Profile {
  id: string;
  full_name: string;
  email: string;
  student_uid: string | null;
}

const ROLE_OPTIONS = [
  { value: "student", label: "Student" },
  { value: "interviewer", label: "Interviewer" },
  { value: "certificate_provider", label: "Certificate Provider" },
  { value: "student_admin", label: "Student Admin" },
] as const;

const ManageUsers = () => {
  const { toast } = useToast();

  // Server-driven list: search / sort / pagination / view all persist in the
  // URL (useServerGrid), so reloading or sharing the link restores the view.
  const table = useServerGrid<Profile>({
    buildQuery: () => supabase.from("profiles").select("*"),
    searchColumns: ["full_name", "email", "student_uid"],
    initialSort: { column: "created_at", ascending: false },
    initialPageSize: 10,
    urlKeyPrefix: "mu_",
  });

  // Roles are a separate table; fetch just the roles for the users on this page.
  const [roles, setRoles] = useState<Record<string, string>>({});

  const loadRolesFor = useCallback(async (ids: string[]) => {
    if (ids.length === 0) {
      setRoles({});
      return;
    }
    const { data } = await supabase
      .from("user_roles")
      .select("user_id, role")
      .in("user_id", ids);
    const map: Record<string, string> = {};
    (data || []).forEach((r: { user_id: string; role: string }) => {
      map[r.user_id] = r.role;
    });
    setRoles(map);
  }, []);

  useEffect(() => {
    loadRolesFor(table.rows.map((u) => u.id));
  }, [table.rows, loadRolesFor]);

  const handleRoleChange = async (userId: string, newRole: string) => {
    try {
      const roleValue = newRole as
        | "student"
        | "interviewer"
        | "certificate_provider"
        | "student_admin";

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
      loadRolesFor(table.rows.map((u) => u.id));
    } catch (error: unknown) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to update user role"),
        variant: "destructive",
      });
    }
  };

  const columns: DataGridColumn<Profile>[] = [
    {
      id: "full_name",
      header: "Name",
      accessorKey: "full_name",
      sortable: true,
    },
    { id: "email", header: "Email", accessorKey: "email", sortable: true, cell: (v) => <span className="break-all">{String(v)}</span> },
    { id: "student_uid", header: "Student UID", accessorKey: "student_uid", cell: (v) => (v ? <code className="text-xs">{String(v)}</code> : <span className="text-muted-foreground">—</span>) },
    {
      id: "role",
      header: "Role",
      cell: (_v, row) => (
        <div className="flex items-center gap-2">
          <Select value={roles[row.id] || ""} onValueChange={(value) => handleRoleChange(row.id, value)}>
            <SelectTrigger className="w-[180px]" aria-label={`Role for ${row.full_name}`}>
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
          {roles[row.id] && <Badge variant="secondary">{roles[row.id].replace("_", " ")}</Badge>}
        </div>
      ),
    },
  ];

  return (
    <DashboardLayout>
      <PageContainer>
        <PageHeader title="Manage Users" description="View and manage all users" />

        {table.loading && table.rows.length === 0 ? (
          <LoadingState label="Loading users..." />
        ) : (
          <DataGrid<Profile>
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
            emptyTitle={table.search ? "No users match your search" : "No users found"}
          />
        )}
      </PageContainer>
    </DashboardLayout>
  );
};

export default ManageUsers;