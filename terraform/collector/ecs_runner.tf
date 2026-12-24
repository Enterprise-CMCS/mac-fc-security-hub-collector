locals {
  app_name             = "security-hub"
  environment          = "dev"
  task_name            = "scheduled-collector"
  repo_arn             = "arn:aws:ecr:us-east-1:037370603820:repository/security-hub-collector"
  role_path            = "/delegatedadmin/developer/"
  permissions_boundary = "arn:aws:iam::037370603820:policy/cms-cloud-admin/developer-boundary-policy"
  ecs_cpu              = 256
  ecs_memory           = 1024
  collector_role_path  = "delegatedadmin/developer/ct-cmcs-mac-fc-cost-usage-role"
}

data "aws_caller_identity" "current" {}

# Assume Role policies

data "aws_partition" "current" {}

data "aws_region" "current" {}

data "aws_iam_policy_document" "ecs_assume_role_policy" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    effect = "Allow"
  }
}

data "aws_iam_policy_document" "events_assume_role_policy" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    effect = "Allow"
  }
}

# SG - ECS

resource "aws_security_group" "ecs_sg" {
  name        = "ecs-${local.app_name}-${local.environment}"
  description = "${local.app_name}-${local.environment} container security group"
  vpc_id      = var.ecs_vpc_id

  tags = {
    Name        = "ecs-${local.app_name}-${local.environment}"
    Environment = local.environment
    Automation  = "Terraform"
  }
}

resource "aws_security_group_rule" "app_ecs_allow_outbound" {
  description       = "Allow all outbound"
  security_group_id = aws_security_group.ecs_sg.id

  type        = "egress"
  from_port   = 0
  to_port     = 0
  protocol    = "-1"
  cidr_blocks = ["0.0.0.0/0"]
}

## ECS schedule task

# Allows CloudWatch Rule to run ECS Task

data "aws_iam_policy_document" "cloudwatch_target_role_policy_doc" {
  statement {
    actions   = ["iam:PassRole"]
    resources = ["*"]
  }

  statement {
    actions   = ["ecs:RunTask"]
    resources = ["*"]
  }
}

resource "aws_iam_role" "cloudwatch_target_role" {
  name                 = "cw-target-role-${local.app_name}-${local.environment}-${local.task_name}"
  description          = "Role allowing CloudWatch Events to run the task"
  assume_role_policy   = data.aws_iam_policy_document.events_assume_role_policy.json
  path                 = local.role_path
  permissions_boundary = local.permissions_boundary
}

resource "aws_iam_role_policy" "cloudwatch_target_role_policy" {
  name   = "${aws_iam_role.cloudwatch_target_role.name}-policy"
  role   = aws_iam_role.cloudwatch_target_role.name
  policy = data.aws_iam_policy_document.cloudwatch_target_role_policy_doc.json
}

# Task role
resource "aws_iam_role" "task_role" {
  name                 = "ecs-task-role-${local.app_name}-${local.environment}-${local.task_name}"
  description          = "Role allowing container definition to execute"
  assume_role_policy   = data.aws_iam_policy_document.ecs_assume_role_policy.json
  path                 = local.role_path
  permissions_boundary = local.permissions_boundary
}

resource "aws_iam_role_policy_attachment" "read_only_everything" {
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
  role       = aws_iam_role.task_role.name
}

data "aws_iam_policy_document" "assume_role" {
  statement {
    actions   = ["sts:AssumeRole"]
    resources = ["arn:aws:iam::*:role/${local.collector_role_path}"]
  }
}

resource "aws_iam_policy" "assume_role" {
  name   = "assume-role-${local.app_name}-${local.environment}-${local.task_name}"
  path   = local.role_path
  policy = data.aws_iam_policy_document.assume_role.json
}

resource "aws_iam_role_policy_attachment" "assume_role" {
  role       = aws_iam_role.task_role.name
  policy_arn = aws_iam_policy.assume_role.arn
}

resource "aws_iam_policy" "s3" {
  name   = "s3-${local.app_name}-${local.environment}-${local.task_name}"
  path   = local.role_path
  policy = data.aws_iam_policy_document.s3.json
}

data "aws_iam_policy_document" "s3" {
  statement {
    sid    = "CollectorResultsS3Access"
    effect = "Allow"
    resources = [
      "arn:aws:s3:::${var.security_hub_collector_results_bucket_name}",
      "arn:aws:s3:::${var.security_hub_collector_results_bucket_name}/*"
    ]
    actions = [
      "s3:GetBucketLocation",
      "s3:PutObject"
    ]
  }
}

resource "aws_iam_role_policy_attachment" "task_s3" {
  role       = aws_iam_role.task_role.name
  policy_arn = aws_iam_policy.s3.arn
}

# Task execution role
resource "aws_iam_role" "task_execution_role" {
  name                 = "ecs-task-exec-role-${local.app_name}-${local.environment}-${local.task_name}"
  description          = "Role allowing ECS tasks to execute"
  assume_role_policy   = data.aws_iam_policy_document.ecs_assume_role_policy.json
  path                 = local.role_path
  permissions_boundary = local.permissions_boundary
}

resource "aws_iam_role_policy" "task_execution_role_policy" {
  name   = "${aws_iam_role.task_execution_role.name}-policy"
  role   = aws_iam_role.task_execution_role.name
  policy = data.aws_iam_policy_document.task_execution_role_policy_doc.json
}

data "aws_iam_policy_document" "task_execution_role_policy_doc" {
  statement {
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]

    resources = ["${aws_cloudwatch_log_group.aws-scanner-inspec.arn}:*"]
  }

  statement {
    actions = [
      "ecr:GetAuthorizationToken",
    ]

    resources = ["*"]
  }

  statement {
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchGetImage",
    ]

    resources = [local.repo_arn]
  }

  statement {
    actions = [
      "secretsmanager:GetSecretValue",
    ]
    resources = [
      "arn:${data.aws_partition.current.partition}:secretsmanager:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:secret:/${local.app_name}-${local.environment}*",
    ]
  }

  statement {
    actions = [
      "ssm:GetParameters",
    ]

    resources = [
      "arn:${data.aws_partition.current.partition}:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter/${local.app_name}-${local.environment}*",
    ]
  }
}

#
# CloudWatch
#

resource "aws_cloudwatch_event_rule" "run_command" {
  name                = "${local.task_name}-${local.environment}"
  description         = "Scheduled task for ${local.task_name} in ${local.environment}"
  schedule_expression = var.schedule_task_expression
  state               = "ENABLED" #Set to DISABLED to stop scheduled execution
}

resource "aws_cloudwatch_event_target" "ecs_scheduled_task" {
  target_id = "run-scheduled-task-${local.task_name}-${local.environment}"
  arn       = aws_ecs_cluster.security_hub_collector_runner.arn
  rule      = aws_cloudwatch_event_rule.run_command.name
  role_arn  = aws_iam_role.cloudwatch_target_role.arn

  ecs_target {
    launch_type = "FARGATE"
    task_count  = 1

    # Use latest active revision
    task_definition_arn = aws_ecs_task_definition.scheduled_task_def.arn

    network_configuration {
      subnets          = var.ecs_subnet_ids
      security_groups  = [aws_security_group.ecs_sg.id]
      assign_public_ip = var.assign_public_ip
    }
  }
}

# ECS task details

resource "aws_ecs_task_definition" "scheduled_task_def" {
  family        = "${local.app_name}-${local.environment}-${local.task_name}"
  network_mode  = "awsvpc"
  task_role_arn = aws_iam_role.task_role.arn

  requires_compatibilities = ["FARGATE"]
  cpu                      = local.ecs_cpu
  memory                   = local.ecs_memory
  execution_role_arn       = aws_iam_role.task_execution_role.arn

  container_definitions = jsonencode([{
    name   = "${local.app_name}-${local.environment}-${local.task_name}"
    image  = "037370603820.dkr.ecr.us-east-1.amazonaws.com/security-hub-collector:${var.repo_tag}"
    cpu    = local.ecs_cpu
    memory = local.ecs_memory
    environment = [
      {
        name  = "S3_BUCKET"
        value = var.security_hub_collector_results_bucket_name
      },
      {
        name  = "S3_KEY"
        value = ""
      },
      {
        name  = "BASE64_TEAM_MAP"
        value = ""
      },
      {
        name  = "TEAMS_API_BASE_URL"
        value = "https://vshjmodi2c.execute-api.us-east-1.amazonaws.com/teams-api-prod"
      },
      {
        name  = "COLLECTOR_ROLE_PATH"
        value = local.collector_role_path
      }
    ]
    secrets = [
      {
        name      = "TEAMS_API_KEY"
        valueFrom = aws_ssm_parameter.teams_api_key.name
      }
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.aws-scanner-inspec.name
        awslogs-region        = data.aws_region.current.name
        awslogs-stream-prefix = local.app_name
      }
    }
    entryPoint = ["/bin/security-hub-collector"]
  }])
}
