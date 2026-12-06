from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from app.storage.repository import MLOpsRepository
from app.mlops.model_metadata import ModelRegistrationRequest

class ModelRegistry:
    """Provides operations to register, retrieve, and track trained models in the system."""

    @staticmethod
    def register_model(db: Session, request: ModelRegistrationRequest) -> Dict[str, Any]:
        """Registers a model version in the database registry."""
        model_obj = MLOpsRepository.save_model_metadata(
            db=db,
            model_name=request.model_name,
            version=request.version,
            features=request.features,
            metrics=request.metrics,
            active=request.active
        )
        return model_obj.to_dict()

    @staticmethod
    def get_active_model(db: Session, model_name: str) -> Optional[Dict[str, Any]]:
        """Fetches the active model metadata of a given model name."""
        return MLOpsRepository.fetch_active_model_metadata(db=db, model_name=model_name)

    @staticmethod
    def list_models(db: Session) -> List[Dict[str, Any]]:
        """Lists all registered models in the registry."""
        return MLOpsRepository.fetch_all_models(db=db)
