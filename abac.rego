package authz

import rego.v1

default allow = false

# All policy data is namespaced per-tenant under data.tenants.<tenant>.*. The tenant
# is supplied on every query as input.tenant; if it is missing this is undefined and
# every rule below fails, so allow stays false. The fixed `tenants` prefix is required:
# a fully dynamic `data[input.tenant]` could resolve to the policy package itself
# (data.authz), which OPA rejects as a recursive rule reference.
tenant_data := data.tenants[input.tenant]


policies_by_id[id] := policy if {
	some policy in tenant_data.policies
	id := policy.id
}

resources_by_id[id] := resource if {
	some resource in tenant_data.resources
	id := resource.id
}

entities_by_name[name] := entity if {
	some entity in tenant_data.entities
	name := entity.name
}

users_by_username[username] := users if {
	some user in tenant_data.users
	username := user.username
	users := {u | some u in tenant_data.users; u.username == username}
}

users_by_id[id] := user if {
	some user in tenant_data.users
	id := user.id
}

attribute_names_by_id[entity_attribute_id] := attribute.name if {
	some entity_attribute in tenant_data.entity_attributes
	entity_attribute_id := entity_attribute.id
	some attribute in tenant_data.attributes
	attribute.id == entity_attribute.attribute_id
}

# ── Role resolution ──────────────────────────────────────────────────────────

get_user_direct_roles(user_id) := {user_role.role_id |
	some user_role in tenant_data.user_roles
	user_role.user_id == user_id
}

get_user_groups(user_id) := {user_group.group_id |
	some user_group in tenant_data.user_groups
	user_group.user_id == user_id
}

get_group_roles(group_ids) := {group_role.role_id |
	some group_role in tenant_data.role_groups
	group_role.group_id in group_ids
}

get_user_all_roles(user_id) := get_user_direct_roles(user_id) | get_group_roles(get_user_groups(user_id))

# ── Permission check ─────────────────────────────────────────────────────────

allow if {
	some role_id in get_user_all_roles(input.subject.id)
	role_has_policy(role_id, input.action, input.entity)
}

role_has_policy(role_id, action, entity) if {
	some role_policy in tenant_data.role_policies
	role_policy.role_id == role_id
	policy := policies_by_id[role_policy.policy_id]
	action in json.unmarshal(policy.actions)
	resource := resources_by_id[policy.resource_id]
	resource.entity_id == entities_by_name[entity].id
	evaluate_condition(json.unmarshal(resource.condition), input.object)
}

# ── Condition evaluation ─────────────────────────────────────────────────────

evaluate_condition(condition, object) if {
	condition.logic == "or"
	some rule in condition.rules
	evaluate_condition_rule(rule, object)
}

evaluate_condition(condition, object) if {
	condition.logic == "and"
	every rule in condition.rules {
		evaluate_condition_rule(rule, object)
	}
}

evaluate_condition(condition, object) if {
	not condition.logic
	evaluate_condition_rule(condition, object)
}

evaluate_condition_rule(rule, object) if {
	rule.logic == "or"
	some nested_rule in rule.rules
	evaluate_single_field_condition(nested_rule, object)
}

evaluate_condition_rule(rule, object) if {
	rule.logic == "and"
	every nested_rule in rule.rules {
		evaluate_single_field_condition(nested_rule, object)
	}
}

evaluate_condition_rule(rule, object) if {
	not rule.logic
	evaluate_single_field_condition(rule, object)
}

evaluate_single_field_condition(condition, object) if {
	condition.operator != "Own"
	attribute_name := attribute_names_by_id[condition.field]
	evaluate_operator(condition.operator, object[attribute_name], condition.value)
}

evaluate_single_field_condition(condition, object) if {
	condition.operator == "Own"
	attribute_name := attribute_names_by_id[condition.field]
	attribute_name == "created_by"
	object[attribute_name] == input.subject.id
}

evaluate_single_field_condition(condition, object) if {
	condition.operator == "Own"
	attribute_name := attribute_names_by_id[condition.field]
	attribute_name == "created_by"
	subject_user := users_by_id[input.subject.id]
	object[attribute_name] == subject_user.email
}

evaluate_single_field_condition(condition, object) if {
	condition.operator == "Own"
	attribute_name := attribute_names_by_id[condition.field]
	attribute_name == "created_by"
	some owner in users_by_username[object[attribute_name]]
	owner.id == input.subject.id
}

evaluate_single_field_condition(condition, object) if {
	condition.operator == "Own"
	attribute_name := attribute_names_by_id[condition.field]
	attribute_name != "created_by"
	object[attribute_name] == input.subject.id
}

# ── Operators ────────────────────────────────────────────────────────────────

evaluate_operator("Equals", v, expected) if { v == expected }
evaluate_operator("NotEquals", v, expected) if { v != expected }
evaluate_operator("Contains", v, expected) if { contains(v, expected) }
evaluate_operator("NotContains", v, expected) if { not contains(v, expected) }
evaluate_operator("StartsWith", v, expected) if { startswith(v, expected) }
evaluate_operator("EndsWith", v, expected) if { endswith(v, expected) }
evaluate_operator("GreaterThan", v, expected) if { v > expected }
evaluate_operator("LessThan", v, expected) if { v < expected }
evaluate_operator("GreaterThanOrEqual", v, expected) if { v >= expected }
evaluate_operator("LessThanOrEqual", v, expected) if { v <= expected }

# ── Debug helpers ─────────────────────────────────────────────────────────────

debug_user_roles := get_user_direct_roles(input.subject.id)

debug_user_groups := get_user_groups(input.subject.id)

debug_allowed_resources := {resource.id |
	some role_id in get_user_all_roles(input.subject.id)
	some role_policy in tenant_data.role_policies
	role_policy.role_id == role_id
	policy := policies_by_id[role_policy.policy_id]
	input.action in json.unmarshal(policy.actions)
	resource := resources_by_id[policy.resource_id]
	resource.entity_id == entities_by_name[input.entity].id
}

user_role_names := {role.name |
	some role in tenant_data.roles
	role.id in get_user_all_roles(input.subject.id)
}

# Debug function to check resource condition evaluation
# NOTE: resource_id is hardcoded — update as needed
debug_resource_condition := result if {
	resource_id := "6e8edfdc-0a4b-44ed-b964-f507ec10b9a6"
	resource := resources_by_id[resource_id]
	condition := json.unmarshal(resource.condition)
	result := {
		"resource_id": resource_id,
		"condition": condition,
		"input_object": input.object,
		"evaluation_result": evaluate_condition(condition, input.object),
	}
}

# Simple debug function to check resource parsing
# NOTE: resource_id is hardcoded — update as needed
debug_resource_parse := result if {
	resource_id := "6e8edfdc-0a4b-44ed-b964-f507ec10b9a6"
	resource := resources_by_id[resource_id]
	result := {
		"resource_found": true,
		"resource_id": resource.id,
		"condition_string": resource.condition,
		"parsed_condition": json.unmarshal(resource.condition),
	}
}

# Debug function to check attribute mapping and field value
# NOTE: field_id is hardcoded — update as needed
debug_attribute_mapping := result if {
	field_id := "9a76e7ed-1699-4710-b515-15794d84cfdf"
	attribute_name := attribute_names_by_id[field_id]
	result := {
		"field_id": field_id,
		"attribute_name": attribute_name,
		"attribute_value": input.object[attribute_name],
		"expected_value": ["3ba749b8-863b-4771-9f51-67ddb26fd909"],
	}
}
