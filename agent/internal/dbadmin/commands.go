package dbadmin

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs the database commands. Every one but
// db.instances takes {instance} (an id from db.instances).
//
//	db.instances    {fresh}                          JSON list of database servers
//	db.list         {instance}                       JSON databases with sizes
//	db.users        {instance}                       JSON logins and their grants
//	db.create       {instance, name, charset, collation, owner}
//	db.drop         {instance, name}
//	db.user_create  {instance, user, host, password, db, level}
//	db.user_password {instance, user, host, password}
//	db.user_drop    {instance, user, host}
//	db.grant        {instance, user, host, db, level}   all | readwrite | readonly | owner (PostgreSQL)
//	db.revoke       {instance, user, host, db}
//	db.export       {instance, db, dest}             dump to a file here; data: path, size
//	db.import       {instance, db, path, create}     load a dump file from here
//	db.query        {instance, db, sql, readonly, limit}  JSON results
//
// databases: false in agent.yaml refuses all of them.
func RegisterCommands(d *dispatch.Dispatcher, a *Admin, enabled bool) {
	reg := func(kind string, h func(ctx context.Context, in *Instance, args map[string]string, out dispatch.Output) *fleetv1.CommandResult) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return fail("disabled", "Database management is turned off on this server (databases: false in agent.yaml).")
			}
			args := cmd.GetArgs()
			in, err := a.Find(ctx, args["instance"])
			if err != nil {
				return failErr(err)
			}
			return h(ctx, in, args, out)
		})
	}
	d.Register("db.instances", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return fail("disabled", "Database management is turned off on this server (databases: false in agent.yaml).")
		}
		list := a.Instances(ctx, cmd.GetArgs()["fresh"] == "true")
		if list == nil {
			list = []*Instance{}
		}
		emit(out, list)
		return ok(map[string]string{"count": strconv.Itoa(len(list))})
	})
	reg("db.list", func(ctx context.Context, in *Instance, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		list, err := a.Databases(ctx, in)
		if err != nil {
			return failErr(err)
		}
		if list == nil {
			list = []Database{}
		}
		emit(out, list)
		return ok(map[string]string{"count": strconv.Itoa(len(list))})
	})
	reg("db.users", func(ctx context.Context, in *Instance, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		list, err := a.Users(ctx, in)
		if err != nil {
			return failErr(err)
		}
		if list == nil {
			list = []User{}
		}
		emit(out, list)
		return ok(map[string]string{"count": strconv.Itoa(len(list))})
	})
	reg("db.create", func(ctx context.Context, in *Instance, x map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(a.CreateDatabase(ctx, in, x["name"], x["charset"], x["collation"], x["owner"]))
	})
	reg("db.drop", func(ctx context.Context, in *Instance, x map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(a.DropDatabase(ctx, in, x["name"]))
	})
	reg("db.user_create", func(ctx context.Context, in *Instance, x map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(a.CreateUser(ctx, in, x["user"], x["host"], x["password"], x["db"], x["level"]))
	})
	reg("db.user_password", func(ctx context.Context, in *Instance, x map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(a.SetPassword(ctx, in, x["user"], x["host"], x["password"]))
	})
	reg("db.user_drop", func(ctx context.Context, in *Instance, x map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(a.DropUser(ctx, in, x["user"], x["host"]))
	})
	reg("db.grant", func(ctx context.Context, in *Instance, x map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(a.Grant(ctx, in, x["user"], x["host"], x["db"], x["level"]))
	})
	reg("db.revoke", func(ctx context.Context, in *Instance, x map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(a.Revoke(ctx, in, x["user"], x["host"], x["db"]))
	})
	reg("db.export", func(ctx context.Context, in *Instance, x map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		size, err := a.Export(ctx, in, x["db"], x["dest"])
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"path": x["dest"], "size": strconv.FormatInt(size, 10)})
	})
	reg("db.import", func(ctx context.Context, in *Instance, x map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(a.Import(ctx, in, x["db"], x["path"], x["create"] == "true"))
	})
	reg("db.query", func(ctx context.Context, in *Instance, x map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		limit, _ := strconv.Atoi(x["limit"])
		res, err := a.Query(ctx, in, x["db"], x["sql"], x["readonly"] != "false", limit)
		if err != nil {
			return failErr(err)
		}
		emit(out, res)
		return ok(map[string]string{"results": strconv.Itoa(len(res.Results)), "error": firstLine(res.Error)})
	})
}

func emit(out dispatch.Output, v any) {
	b, _ := json.Marshal(v)
	for len(b) > 0 {
		n := min(len(b), 32<<10)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
		b = b[n:]
	}
}

func ok(data map[string]string) *fleetv1.CommandResult {
	if data == nil {
		data = map[string]string{}
	}
	return &fleetv1.CommandResult{Ok: true, Data: data}
}

func result(err error) *fleetv1.CommandResult {
	if err != nil {
		return failErr(err)
	}
	return ok(nil)
}

func fail(code, msg string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
}

func failErr(err error) *fleetv1.CommandResult {
	code := "failed"
	for _, e := range []error{ErrInvalid, ErrNotFound, ErrDenied} {
		if errors.Is(err, e) {
			code = e.Error()
		}
	}
	msg := err.Error()
	if i := strings.Index(msg, ": "); i > 0 && code != "failed" {
		msg = msg[i+2:]
	}
	return fail(code, msg)
}
