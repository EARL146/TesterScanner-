import React from 'react';
import UpgradePlans from '../components/UpgradePlans';

export default function PlansPage({ reports, user, activePlan, activePlanMeta, onPlanUnlocked }) {
  return (
    <UpgradePlans
      reports={reports}
      user={user}
      activePlan={activePlan}
      activePlanMeta={activePlanMeta}
      onPlanUnlocked={onPlanUnlocked}
    />
  );
}
