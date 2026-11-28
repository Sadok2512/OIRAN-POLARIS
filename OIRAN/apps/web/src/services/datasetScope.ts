export function withDataset(path:string,datasetId?:string){
  if(!datasetId)return path;
  return `${path}${path.includes('?')?'&':'?'}dataset_id=${encodeURIComponent(datasetId)}`;
}
