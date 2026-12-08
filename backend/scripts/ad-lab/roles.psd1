@{
    # Role -> department OU and security groups (birthright access).
    # Change access here, never on individual users.
    Departments = @('Finance', 'HR', 'IT', 'Marketing', 'Clinical')

    Roles = @{
        'Finance-Analyst'   = @{ Department = 'Finance';   Groups = @('GG-All-Staff', 'GG-Finance-Read') }
        'Finance-Approver'  = @{ Department = 'Finance';   Groups = @('GG-All-Staff', 'GG-Finance-Read', 'GG-Finance-Approvers') }
        'HR-Generalist'     = @{ Department = 'HR';        Groups = @('GG-All-Staff', 'GG-HR-Records') }
        'IT-Support'        = @{ Department = 'IT';        Groups = @('GG-All-Staff', 'GG-IT-Helpdesk') }
        'IT-Engineer'       = @{ Department = 'IT';        Groups = @('GG-All-Staff', 'GG-IT-Helpdesk', 'GG-IT-Servers-Read') }
        'Marketing-Coord'   = @{ Department = 'Marketing'; Groups = @('GG-All-Staff', 'GG-Marketing-Share') }
        'Clinical-Nurse'    = @{ Department = 'Clinical';  Groups = @('GG-All-Staff', 'GG-Clinical-EHR-User') }
        'Clinical-Reception'= @{ Department = 'Clinical';  Groups = @('GG-All-Staff', 'GG-Clinical-Scheduling') }
    }

    # Groups treated as privileged by the access report.
    PrivilegedGroups = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'GG-Finance-Approvers', 'GG-T0-Admins')
}
