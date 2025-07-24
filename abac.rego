package authz

import rego.v1

default allow = false

allow if {
    user_has_permission
}

user_has_permission if {
    # Get all roles for the user (direct roles + group roles)
    user_roles := get_user_all_roles(input.subject.id)

    # Check if any of these roles have policies that allow the action
    has_permission_for_roles(user_roles, input.action, input.entity)
}

# Check if any of the user's roles have permission for the action
has_permission_for_roles(user_roles, action, entity) if {
    some i
    role_id := user_roles[i]
    role_has_policy(role_id, action, entity)
}

# Get all roles for a user (direct roles + group roles)
get_user_all_roles(user_id) := all_roles if {
	# Get direct user roles
	direct_roles := get_user_direct_roles(user_id)

	# Get user's groups
	user_groups := get_user_groups(user_id)

	# Get roles from user's groups
	group_roles := get_group_roles(user_groups)

	# Combine all roles
	all_roles := array.concat(direct_roles, group_roles)
}

# Get direct roles assigned to a user
get_user_direct_roles(user_id) := [role_id |
	some i
	user_role := data.user_roles[i]
	user_role.user_id == user_id
	role_id := user_role.role_id
]

# Get groups that a user belongs to
get_user_groups(user_id) := [group_id |
	some i
	user_group := data.user_groups[i]
	user_group.user_id == user_id
	group_id := user_group.group_id
]

# Get roles assigned to groups
get_group_roles(group_ids) := [role_id |
	some i
	group_role := data.role_groups[i]
	group_role.group_id in group_ids
	role_id := group_role.role_id
]

# Check if a role has a policy that allows the action on the entity
role_has_policy(role_id, action, entity) if {
    some i
    role_policy := data.role_policies[i]
    role_policy.role_id == role_id
    policy := get_policy_by_id(role_policy.policy_id)
    policy_allows_action(policy, action, entity)
}

# Get policy by ID
get_policy_by_id(policy_id) := policy if {
	some i
	policy := data.policies[i]
	policy.id == policy_id
}

# Check if policy allows the action on the entity
policy_allows_action(policy, action, entity) if {
	# Parse the actions from the policy (assuming it's a JSON string)
	actions := json.unmarshal(policy.actions)

	# Check if the requested action is in the allowed actions
	action in actions

	# Check if the policy applies to the requested entity
	resource := get_resource_by_id(policy.resource_id)
	resource.entity_id == get_entity_id_by_name(entity)
	
	# Check attribute-level filtering conditions
	evaluate_resource_conditions(resource, input.object)
}

# Get resource by ID
get_resource_by_id(resource_id) := resource if {
	some i
	resource := data.resources[i]
	resource.id == resource_id
}

# Get entity ID by name
get_entity_id_by_name(entity_name) := entity_id if {
	some i
	entity := data.entities[i]
	entity.name == entity_name
	entity_id := entity.id
}

# Evaluate resource conditions against object attributes
evaluate_resource_conditions(resource, object) if {
	# Parse the condition from the resource
	condition := json.unmarshal(resource.condition)
	
	# Evaluate the condition against the object
	evaluate_condition(condition, object)
}

# Evaluate a condition against an object
evaluate_condition(condition, object) if {
	# Handle top-level OR logic
	condition.logic == "or"
	some i
	rule := condition.rules[i]
	evaluate_condition_rule(rule, object)
}

evaluate_condition(condition, object) if {
	# Handle top-level AND logic
	condition.logic == "and"
	every rule in condition.rules {
		evaluate_condition_rule(rule, object)
	}
}

evaluate_condition(condition, object) if {
	# Base case: single rule
	evaluate_condition_rule(condition, object)
}

# Evaluate a condition rule (handles nested logic)
evaluate_condition_rule(rule, object) if {
	# Handle nested OR logic
	rule.logic == "or"
	some i
	nested_rule := rule.rules[i]
	evaluate_single_field_condition(nested_rule, object)
}

evaluate_condition_rule(rule, object) if {
	# Handle nested AND logic
	rule.logic == "and"
	every nested_rule in rule.rules {
		evaluate_single_field_condition(nested_rule, object)
	}
}

evaluate_condition_rule(rule, object) if {
	# Base case: single field condition
	evaluate_single_field_condition(rule, object)
}

# Evaluate a single field condition (non-recursive)
evaluate_single_field_condition(condition, object) if {
	condition.field
	condition.value
	condition.operator
	
	# Get the attribute value from the object
	attribute_value := get_object_attribute_value(object, condition.field)
	
	# Apply the operator
	evaluate_operator(condition.operator, attribute_value, condition.value)
}

# Get attribute value from object by field ID
get_object_attribute_value(object, field_id) := value if {
	# Map field ID to attribute name
	attribute_name := get_attribute_name_by_id(field_id)
	
	# Get value from object
	value := object[attribute_name]
}

# Get attribute name by entity_attribute_id
get_attribute_name_by_id(entity_attribute_id) := attribute_name if {
	some i
	entity_attribute := data.entity_attributes[i]
	entity_attribute.id == entity_attribute_id
	
	some j
	attribute := data.attributes[j]
	attribute.id == entity_attribute.attribute_id
	attribute_name := attribute.name
}

# Evaluate operators
evaluate_operator("Equals", actual_value, expected_value) if {
	actual_value == expected_value
}

evaluate_operator("NotEquals", actual_value, expected_value) if {
	actual_value != expected_value
}

evaluate_operator("Contains", actual_value, expected_value) if {
	contains(actual_value, expected_value)
}

evaluate_operator("NotContains", actual_value, expected_value) if {
	not contains(actual_value, expected_value)
}

evaluate_operator("StartsWith", actual_value, expected_value) if {
	startswith(actual_value, expected_value)
}

evaluate_operator("EndsWith", actual_value, expected_value) if {
	endswith(actual_value, expected_value)
}

evaluate_operator("GreaterThan", actual_value, expected_value) if {
	actual_value > expected_value
}

evaluate_operator("LessThan", actual_value, expected_value) if {
	actual_value < expected_value
}

evaluate_operator("GreaterThanOrEqual", actual_value, expected_value) if {
	actual_value >= expected_value
}

evaluate_operator("LessThanOrEqual", actual_value, expected_value) if {
	actual_value <= expected_value
}


# Debug helpers
debug_user_roles := get_user_direct_roles(input.subject.id) if {
	input.subject.id
}

debug_user_groups := get_user_groups(input.subject.id) if {
	input.subject.id
}
# Debug function to list all resource IDs for which user has action allowed
debug_allowed_resources := resource_ids if {
    # Get all roles for the user (direct roles + group roles)
    user_roles := get_user_all_roles(input.subject.id)
    
    # Get all resource IDs that any of these roles can access
    resource_ids := [resource.id |
        some i
        role_id := user_roles[i]
        
        # Get all policies for this role
        some j
        role_policy := data.role_policies[j]
        role_policy.role_id == role_id
        
        # Get the policy details
        policy := get_policy_by_id(role_policy.policy_id)
        
        # Check if policy allows the requested action
        actions := json.unmarshal(policy.actions)
        input.action in actions
        
        # Get the resource for this policy
        resource := get_resource_by_id(policy.resource_id)
        
        # Check if resource applies to the requested entity
        resource.entity_id == get_entity_id_by_name(input.entity)
    ]
}

user_role_names := [role.name |
	some i
	role := data.roles[i]
	role.id in get_user_all_roles(input.subject.id)
]