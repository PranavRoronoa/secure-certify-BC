import { Link, useLocation } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Rosette } from "@/components/record/Rosette";
import PublicLayout from "@/components/shell/PublicLayout";

const NotFound = () => {
  const location = useLocation();

  return (
    <PublicLayout>
      <div className="mx-auto max-w-2xl px-4 py-16 text-center sm:px-6 lg:py-24">
        <Rosette seed={location.pathname} className="mx-auto h-40 w-40 text-primary" settle />
        <h1 className="mt-8 text-[2rem] font-extrabold leading-tight tracking-[-0.02em] sm:text-[2.75rem]">This page isn’t on record</h1>
        <p className="text-pretty mx-auto mt-3 max-w-md leading-relaxed text-muted-foreground">
          Error 404. We couldn’t find <span className="hash rounded-md bg-muted px-1.5 py-0.5">{location.pathname}</span>. It may have moved, or the
          link may have been copied incorrectly.
        </p>
        <div className="mt-8 flex flex-col justify-center gap-2 sm:flex-row">
          <Button asChild size="lg">
            <Link to="/">Back to home</Link>
          </Button>
          <Button asChild size="lg" variant="outline">
            <Link to="/dashboard/verify">Verify a certificate</Link>
          </Button>
        </div>
      </div>
    </PublicLayout>
  );
};

export default NotFound;
