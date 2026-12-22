use application::decisions::{ApproveArgs, DenyArgs};
use domain::model::{ApprovalRequest, Level};

pub(crate) fn fixture_request() -> ApprovalRequest {
    ApprovalRequest {
        id: None,
        agent: "agent1".into(),
        target_host: "host1".into(),
        family: "docker restart".into(),
        level: Level::LDanger,
        command_raw: "docker restart nginx".into(),
        host_key: "".into(),
        created_at: None,
    }
}

pub(crate) fn args() -> ApproveArgs {
    ApproveArgs {
        agent: "agent1".into(),
        family: "docker restart".into(),
        host: "host1".into(),
    }
}

pub(crate) fn deny_args() -> DenyArgs {
    DenyArgs {
        agent: "agent1".into(),
        family: "docker restart".into(),
        host: "host1".into(),
        reason: "out of policy".into(),
    }
}
