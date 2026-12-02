export function assessReport(report) {
  const high = report.findings.filter(f => f.severity === 'high').length;
  const warnings = report.findings.filter(f => f.severity === 'warning').length;
  const missing = report.skipped.filter(f => f.incomplete !== false).length;
  const reasons = [];
  if (high) reasons.push(`${high} high-priority finding${high === 1 ? '' : 's'}: resolve credential matches or regular GitHub file-size blockers before uploading.`);
  if (warnings) reasons.push(`${warnings} warning${warnings === 1 ? ' needs' : 's need'} review. Some may be intentional configuration or examples.`);
  if (missing) reasons.push(`${missing} file${missing === 1 ? '' : 's'} could not be fully inspected. See scan coverage for the reasons.`);
  if (report.notices.length) reasons.push('The scanner reported coverage or ignore-rule limitations. Review the notices below.');
  if (!report.scanned) reasons.push('No files in the selected scope were inspected.');
  let state, title;
  if (high) { state = 'not-ready'; title = 'Do not upload yet'; }
  else if (missing || report.notices.length || !report.scanned) { state = 'incomplete'; title = 'Cannot confirm readiness'; }
  else if (warnings) { state = 'review'; title = 'Review before uploading'; }
  else { state = 'ready'; title = 'No blockers detected in this scan'; reasons.push('No supported credential patterns or blocking size issues were detected in the inspected scope.'); }
  if (report.ignored) reasons.push(`${report.ignored} file${report.ignored === 1 ? '' : 's'} were excluded by ignore rules or Git metadata rules. Excluded content was not inspected.`);
  const binary = report.skipped.filter(f => f.incomplete === false).length;
  if (binary) reasons.push(`${binary} binary/media file${binary === 1 ? '' : 's'} received name and size checks only. Their contents were not checked for secrets.`);
  return { state, title, reasons, scope: 'Selected current files only. No Git history, staged-content check, malware scan, or guarantee of safe publication.' };
}
