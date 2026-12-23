moved {
  from = module.security_hub_collector_runner.aws_security_group.ecs_sg
  to   = aws_security_group.ecs_sg
}

moved {
  from = module.security_hub_collector_runner.aws_security_group_rule.app_ecs_allow_outbound
  to   = aws_security_group_rule.app_ecs_allow_outbound
}

moved {
  from = module.security_hub_collector_runner.aws_iam_role.cloudwatch_target_role
  to   = aws_iam_role.cloudwatch_target_role
}

moved {
  from = module.security_hub_collector_runner.aws_iam_role_policy.cloudwatch_target_role_policy
  to   = aws_iam_role_policy.cloudwatch_target_role_policy
}

moved {
  from = module.security_hub_collector_runner.aws_iam_role.task_role
  to   = aws_iam_role.task_role
}

moved {
  from = module.security_hub_collector_runner.aws_iam_role_policy_attachment.read_only_everything
  to   = aws_iam_role_policy_attachment.read_only_everything
}

moved {
  from = module.security_hub_collector_runner.aws_iam_policy.assume_role
  to   = aws_iam_policy.assume_role
}

moved {
  from = module.security_hub_collector_runner.aws_iam_role_policy_attachment.assume_role
  to   = aws_iam_role_policy_attachment.assume_role
}

moved {
  from = module.security_hub_collector_runner.aws_iam_policy.s3
  to   = aws_iam_policy.s3
}

moved {
  from = module.security_hub_collector_runner.aws_iam_role_policy_attachment.task_s3
  to   = aws_iam_role_policy_attachment.task_s3
}

moved {
  from = module.security_hub_collector_runner.aws_iam_role.task_execution_role
  to   = aws_iam_role.task_execution_role
}

moved {
  from = module.security_hub_collector_runner.aws_iam_role_policy.task_execution_role_policy
  to   = aws_iam_role_policy.task_execution_role_policy
}

moved {
  from = module.security_hub_collector_runner.aws_cloudwatch_event_rule.run_command
  to   = aws_cloudwatch_event_rule.run_command
}

moved {
  from = module.security_hub_collector_runner.aws_cloudwatch_event_target.ecs_scheduled_task
  to   = aws_cloudwatch_event_target.ecs_scheduled_task
}

moved {
  from = module.security_hub_collector_runner.aws_ecs_task_definition.scheduled_task_def
  to   = aws_ecs_task_definition.scheduled_task_def
}
