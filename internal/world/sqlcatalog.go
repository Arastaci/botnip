package world

import (
	"maps"
	"slices"
	"strings"
	"sync"
)

// The catalog is what an injection is used on first: which tables are there, and which
// columns? Every role may ask. information_schema shows only what the role can use.

var catalogColumns = map[string][]string{
	"information_schema.tables": list("table_catalog,table_schema,table_name,table_type,self_referencing_column_name,reference_generation," +
		"user_defined_type_catalog,user_defined_type_schema,user_defined_type_name,is_insertable_into,is_typed,commit_action"),
	"information_schema.columns": list("table_catalog,table_schema,table_name,column_name,ordinal_position,column_default,is_nullable,data_type," +
		"character_maximum_length,character_octet_length,numeric_precision,numeric_precision_radix,numeric_scale,datetime_precision," +
		"interval_type,interval_precision,character_set_catalog,character_set_schema,character_set_name,collation_catalog,collation_schema," +
		"collation_name,domain_catalog,domain_schema,domain_name,udt_catalog,udt_schema,udt_name,scope_catalog,scope_schema,scope_name," +
		"maximum_cardinality,dtd_identifier,is_self_referencing,is_identity,identity_generation,identity_start,identity_increment," +
		"identity_maximum,identity_minimum,identity_cycle,is_generated,generation_expression,is_updatable"),
	"information_schema.schemata": list("catalog_name,schema_name,schema_owner,default_character_set_catalog,default_character_set_schema," +
		"default_character_set_name,sql_path"),
	"pg_catalog.pg_tables": list("schemaname,tablename,tableowner,tablespace,hasindexes,hasrules,hastriggers,rowsecurity"),
	"pg_catalog.pg_class": list("oid,relname,relnamespace,reltype,reloftype,relowner,relam,relfilenode,reltablespace,relpages,reltuples," +
		"relallvisible,reltoastrelid,relhasindex,relisshared,relpersistence,relkind,relnatts,relchecks,relhasrules,relhastriggers," +
		"relhassubclass,relrowsecurity,relforcerowsecurity,relispopulated,relreplident,relispartition,relrewrite,relfrozenxid,relminmxid," +
		"relacl,reloptions,relpartbound"),
	"pg_catalog.pg_attribute": list("attrelid,attname,atttypid,attlen,attnum,atttypmod,attndims,attbyval,attalign,attstorage,attcompression," +
		"attnotnull,atthasdef,atthasmissing,attidentity,attgenerated,attisdropped,attislocal,attinhcount,attcollation,attstattarget,attacl," +
		"attoptions,attfdwoptions,attmissingval"),
	"pg_catalog.pg_type":      list("oid,typname,typnamespace,typowner,typlen,typbyval,typtype,typcategory,typispreferred,typisdefined,typdelim"),
	"pg_catalog.pg_database":  list("oid,datname,datdba,encoding,datistemplate,datallowconn,datconnlimit,dattablespace,datcollate,datctype,datacl"),
	"pg_catalog.pg_namespace": list("oid,nspname,nspowner,nspacl"),
	"pg_catalog.pg_roles": list("rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolconnlimit,rolpassword," +
		"rolvaliduntil,rolbypassrls,rolconfig,oid"),
	"pg_catalog.pg_user": list("usename,usesysid,usecreatedb,usesuper,userepl,usebypassrls,passwd,valuntil,useconfig"),
}

// PostgreSQL's own tables, and those of them that only a superuser may read.
var (
	systemTables = list("pg_type,pg_foreign_table,pg_subscription,pg_attribute,pg_proc,pg_class,pg_attrdef,pg_constraint," +
		"pg_inherits,pg_index,pg_operator,pg_opfamily,pg_opclass,pg_am,pg_amop,pg_amproc,pg_language," +
		"pg_largeobject_metadata,pg_aggregate,pg_statistic_ext,pg_rewrite,pg_trigger,pg_event_trigger," +
		"pg_description,pg_cast,pg_enum,pg_namespace,pg_conversion,pg_depend,pg_database,pg_db_role_setting," +
		"pg_tablespace,pg_auth_members,pg_shdepend,pg_shdescription,pg_ts_config,pg_ts_config_map,pg_ts_dict," +
		"pg_ts_parser,pg_ts_template,pg_extension,pg_foreign_data_wrapper,pg_foreign_server,pg_policy," +
		"pg_replication_origin,pg_default_acl,pg_init_privs,pg_seclabel,pg_shseclabel,pg_collation," +
		"pg_parameter_acl,pg_partitioned_table,pg_range,pg_transform,pg_sequence,pg_publication," +
		"pg_publication_namespace,pg_publication_rel,pg_subscription_rel")
	secretTables = list("pg_statistic,pg_authid,pg_statistic_ext_data,pg_user_mapping,pg_largeobject")
)

func (w *World) database() string { return strings.ReplaceAll(w.Slug, "-", "_") }

// catalog returns a view of the catalog as the API's role sees it, or nil.
func (w *World) catalog(schema, name string) *rowset {
	if schema == "" {
		schema = "pg_catalog"
	}
	columns := catalogColumns[schema+"."+name]
	if columns == nil {
		return nil
	}
	return &rowset{name: name, columns: columns, read: sync.OnceValues(func() ([][]val, int) {
		return cells(columns, w.catalogRows(name))
	})}
}

// joinable are the relations that queries join, always by their keys. What several of them
// have to say is one row for each column of a table, or for each table.
var joinable = map[string]string{
	"pg_class": "pg_catalog", "pg_namespace": "pg_catalog", "pg_attribute": "pg_catalog", "pg_type": "pg_catalog",
	"tables": "information_schema", "columns": "information_schema",
}

// joined returns that for some of them. A column is called pg_class.oid there.
func (w *World) joined(relations []string) *rowset {
	var columns []string
	for _, name := range relations {
		for _, c := range catalogColumns[joinable[name]+"."+name] {
			columns = append(columns, name+"."+c)
		}
	}
	return &rowset{columns: columns, read: sync.OnceValues(func() ([][]val, int) {
		first, keys := "columns", [][4]string{{"columns", "table_name", "tables", "table_name"}}
		switch {
		case slices.Contains(relations, "columns"):
		case slices.Contains(relations, "pg_attribute"):
			first, keys = "pg_attribute", [][4]string{{"pg_attribute", "attrelid", "pg_class", "oid"}, {"pg_attribute", "atttypid", "pg_type", "oid"},
				{"pg_class", "relnamespace", "pg_namespace", "oid"}}
		default:
			first, keys = "pg_class", [][4]string{{"pg_class", "relnamespace", "pg_namespace", "oid"}}
		}
		var rows []map[string]any
		for _, row := range w.catalogRows(first) {
			whole := map[string]any{}
			for c, v := range row {
				whole[first+"."+c] = v
			}
			rows = append(rows, whole)
		}
		for _, k := range keys {
			others := w.catalogRows(k[2])
			for _, row := range rows {
				for _, other := range others {
					if other[k[3]] == row[k[0]+"."+k[1]] {
						for c, v := range other {
							row[k[2]+"."+c] = v
						}
						break
					}
				}
			}
		}
		return cells(columns, rows)
	})}
}

// cells puts rows into the order of the columns. What a row does not say is NULL.
func cells(columns []string, rows []map[string]any) ([][]val, int) {
	out := make([][]val, len(rows))
	for i, row := range rows {
		out[i] = make([]val, len(columns))
		for j, column := range columns {
			switch v := row[column].(type) {
			case string:
				out[i][j] = val{kind: valString, typ: "name", s: v}
			case int:
				out[i][j] = val{kind: valNumber, n: float64(v)}
			case bool:
				out[i][j] = val{kind: valBool, b: v}
			}
		}
	}
	return out, len(rows)
}

// otherNames are the names of otherTables, sorted.
var otherNames = slices.Sorted(maps.Keys(otherTables))

// tableID is the object ID of a table, or 0 if there is none of that name.
func (w *World) tableID(name string) int {
	if name == w.noun {
		return 16390
	}
	if i := slices.Index(otherNames, name); i >= 0 {
		return 16401 + 9*i
	}
	if i := slices.Index(secretTables, name); i >= 0 {
		return 1213 + 37*i
	}
	if i := slices.Index(systemTables, name); i >= 0 {
		return 1213 + 37*(len(secretTables)+i)
	}
	return 0
}

// regclass reads the name of a table as its object ID.
func (w *World) regclass(v val) val {
	if v.kind != valString {
		return v
	}
	name := strings.TrimPrefix(strings.TrimPrefix(v.s, "public."), "pg_catalog.")
	id := w.tableID(name)
	if id == 0 {
		at := -1
		if v.pos > 0 {
			at = v.pos
		}
		panic(sqlError{`relation "` + clip(v.s, 60) + `" does not exist`, at, ""})
	}
	return val{kind: valNumber, typ: "regclass", n: float64(id), s: name}
}

// catalogTypes are the types of the tables' columns, with their object IDs.
var catalogTypes = map[string]int{"bool": 16, "int4": 23, "text": 25, "bpchar": 1042, "varchar": 1043, "timestamp": 1114, "numeric": 1700, "uuid": 2950}

func (w *World) catalogRows(name string) (rows []map[string]any) {
	add := func(row map[string]any) { rows = append(rows, row) }
	db := w.database()
	const public, system, postgres, web = 2200, 11, 10, 16385 // object IDs
	switch name {
	case "tables":
		table := func(schema, name string) {
			add(map[string]any{"table_catalog": db + "_production", "table_schema": schema, "table_name": name, "table_type": "BASE TABLE",
				"is_insertable_into": "YES", "is_typed": "NO"})
		}
		table("public", w.noun)
		for _, name := range systemTables {
			table("pg_catalog", name)
		}
	case "columns":
		for i, c := range tableColumns {
			row := map[string]any{"table_catalog": db + "_production", "table_schema": "public", "table_name": w.noun, "column_name": c.name,
				"ordinal_position": i + 1, "is_nullable": "NO", "data_type": c.typ, "udt_catalog": db + "_production", "udt_schema": "pg_catalog",
				"udt_name": c.short, "is_self_referencing": "NO", "is_identity": "NO", "identity_cycle": "NO", "is_generated": "NEVER", "is_updatable": "YES"}
			if c.null {
				row["is_nullable"] = "YES"
			}
			if c.fallback != "" {
				row["column_default"] = c.fallback
			}
			if c.length > 0 {
				row["character_maximum_length"] = c.length
			}
			add(row)
		}
	case "schemata":
		for _, s := range [][2]string{{"information_schema", "postgres"}, {"pg_catalog", "postgres"}, {"public", "pg_database_owner"}} {
			add(map[string]any{"catalog_name": db + "_production", "schema_name": s[0], "schema_owner": s[1]})
		}
	case "pg_tables":
		table := func(schema, name, owner string, indexed bool) {
			add(map[string]any{"schemaname": schema, "tablename": name, "tableowner": owner, "hasindexes": indexed, "hasrules": false,
				"hastriggers": false, "rowsecurity": false})
		}
		table("public", w.noun, db+"_web", true)
		for _, name := range otherNames {
			table("public", name, db+"_web", true)
		}
		for _, name := range slices.Concat(secretTables, systemTables) {
			table("pg_catalog", name, "postgres", true)
		}
	case "pg_class":
		table := func(oid int, name string, schema, owner, columns, size int) {
			add(map[string]any{"oid": oid, "relname": name, "relnamespace": schema, "relowner": owner, "relfilenode": oid, "reltuples": size,
				"relhasindex": true, "relisshared": false, "relpersistence": "p", "relkind": "r", "relnatts": columns, "relchecks": 0,
				"relhasrules": false, "relhastriggers": false, "relrowsecurity": false, "relispopulated": true, "relispartition": false})
		}
		table(w.tableID(w.noun), w.noun, public, web, len(tableColumns), -1) // never analyzed
		for _, name := range otherNames {
			table(w.tableID(name), name, public, web, len(otherTables[name]), -1)
		}
		for i, name := range slices.Concat(secretTables, systemTables) {
			table(w.tableID(name), name, system, postgres, 8+i%23, 11+i*i)
		}
	case "pg_attribute":
		column := func(table, name, typ string, i int, null, fallback bool) {
			add(map[string]any{"attrelid": w.tableID(table), "attname": name, "atttypid": catalogTypes[typ], "attnum": i + 1, "atttypmod": -1,
				"attndims": 0, "attnotnull": !null, "atthasdef": fallback, "atthasmissing": false, "attidentity": "", "attgenerated": "",
				"attisdropped": false, "attislocal": true, "attinhcount": 0})
		}
		for i, c := range tableColumns {
			column(w.noun, c.name, c.short, i, c.null, c.fallback != "")
		}
		for _, table := range otherNames {
			for i, name := range otherTables[table] {
				typ := "varchar"
				if strings.HasSuffix(name, "_at") {
					typ = "timestamp"
				} else if name == "id" || name == "user_id" {
					typ = "uuid"
				} else if name == "token_url" { // as in the SQL dump
					typ = "text"
				}
				column(table, name, typ, i, i > 1, false)
			}
		}
	case "pg_type":
		for _, name := range slices.Sorted(maps.Keys(catalogTypes)) {
			add(map[string]any{"oid": catalogTypes[name], "typname": name, "typnamespace": system, "typowner": postgres, "typtype": "b",
				"typisdefined": true, "typdelim": ","})
		}
	case "pg_database":
		for i, name := range []string{"postgres", db + "_production", "template1", "template0"} {
			add(map[string]any{"oid": []int{5, 16386, 1, 4}[i], "datname": name, "datdba": postgres, "encoding": 6, "datistemplate": i > 1,
				"datallowconn": i < 3, "datconnlimit": -1, "dattablespace": 1663, "datcollate": "en_US.utf8", "datctype": "en_US.utf8"})
		}
	case "pg_namespace":
		for i, name := range []string{"pg_toast", "pg_catalog", "public", "information_schema"} {
			add(map[string]any{"oid": []int{99, system, public, 13231}[i], "nspname": name, "nspowner": []int{postgres, postgres, 6171, postgres}[i]})
		}
	case "pg_roles", "pg_user":
		for i, name := range []string{"postgres", db + "_web", db + "_reports"} {
			super, id := i == 0, []int{postgres, web, web + 2}[i]
			add(map[string]any{"rolname": name, "rolsuper": super, "rolinherit": true, "rolcreaterole": super, "rolcreatedb": super, "rolcanlogin": true,
				"rolreplication": super, "rolconnlimit": -1, "rolpassword": "********", "rolbypassrls": super, "oid": id,
				"usename": name, "usesysid": id, "usecreatedb": super, "usesuper": super, "userepl": super, "usebypassrls": super, "passwd": "********"})
		}
	}
	return rows
}
